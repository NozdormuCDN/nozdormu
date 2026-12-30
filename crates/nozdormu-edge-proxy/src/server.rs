//! TCP HTTP/1.1 + HTTP/2 ingress server helpers using direct unboxed `hyper` HTTP/1.1 and HTTP/2
//! builders with graceful connection draining.

use std::convert::Infallible;
use std::io::{self, IoSlice};
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use http::Request;
use hyper::body::Incoming;
use hyper::server::conn::{http1, http2};
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use hyper_util::server::conn::auto;
use nozdormu_edge_tls::TlsIngressState;
use nozdormu_edge_upstream::{BoxBody, IngressTransportTuning, apply_tcp_tuning};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt as _, ReadBuf};
use tokio::net::TcpListener;
use tokio::sync::watch;

use crate::direct_ingress_h1::{serve_direct_h1_connection, serve_direct_h1_tls_connection};
use crate::direct_ingress_h2::serve_direct_h2_tls_connection;
use crate::h2_fast_engine::serve_zero_alloc_h2_tls_connection;
use crate::headers::format_ip_header_value;
use crate::pipeline::{ConnContext, IngressProtocol, ProxyPipeline};

const H1_HEADER_READ_TIMEOUT: Duration = Duration::from_secs(10);
const H1_MAX_BUF_SIZE: usize = 64 * 1024;
const H2_MAX_CONCURRENT_STREAMS: u32 = 256;
const H2_MAX_HEADER_LIST_SIZE: u32 = 64 * 1024;
const H2_MAX_SEND_BUF_SIZE: usize = 256 * 1024;
const H2_MAX_LOCAL_ERROR_RESET_STREAMS: usize = 128;
const H2_KEEPALIVE_INTERVAL: Duration = Duration::from_secs(15);
const H2_KEEPALIVE_TIMEOUT: Duration = Duration::from_secs(10);
const TLS_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);
const TLS_SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(2);

/// Configuration for graceful listener drain on shutdown.
#[derive(Debug, Clone, Copy)]
pub struct ServerDrainConfig {
    /// Maximum time to wait for in-flight requests/connections to complete after stopping accept.
    pub drain_timeout: Duration,
}

impl Default for ServerDrainConfig {
    fn default() -> Self {
        Self {
            drain_timeout: Duration::from_secs(15),
        }
    }
}

fn plain_h1_builder() -> http1::Builder {
    let mut b = http1::Builder::new();
    b.timer(TokioTimer::new())
        .header_read_timeout(H1_HEADER_READ_TIMEOUT)
        .max_buf_size(H1_MAX_BUF_SIZE);
    b
}

fn configure_h2_builder(b: &mut http2::Builder<TokioExecutor>, tuning: &IngressTransportTuning) {
    b.timer(TokioTimer::new())
        .adaptive_window(tuning.h2.adaptive_window)
        .initial_stream_window_size(tuning.h2.effective_stream_window())
        .initial_connection_window_size(tuning.h2.effective_connection_window())
        .max_concurrent_streams(H2_MAX_CONCURRENT_STREAMS)
        .max_header_list_size(H2_MAX_HEADER_LIST_SIZE)
        .max_send_buf_size(H2_MAX_SEND_BUF_SIZE)
        .max_local_error_reset_streams(Some(H2_MAX_LOCAL_ERROR_RESET_STREAMS))
        .keep_alive_interval(Some(H2_KEEPALIVE_INTERVAL))
        .keep_alive_timeout(H2_KEEPALIVE_TIMEOUT);
}

fn configure_auto_builder(b: &mut auto::Builder<TokioExecutor>, tuning: &IngressTransportTuning) {
    b.http1()
        .timer(TokioTimer::new())
        .header_read_timeout(H1_HEADER_READ_TIMEOUT)
        .max_buf_size(H1_MAX_BUF_SIZE);
    b.http2()
        .timer(TokioTimer::new())
        .adaptive_window(tuning.h2.adaptive_window)
        .initial_stream_window_size(tuning.h2.effective_stream_window())
        .initial_connection_window_size(tuning.h2.effective_connection_window())
        .max_concurrent_streams(H2_MAX_CONCURRENT_STREAMS)
        .max_header_list_size(H2_MAX_HEADER_LIST_SIZE)
        .max_send_buf_size(H2_MAX_SEND_BUF_SIZE)
        .max_local_error_reset_streams(Some(H2_MAX_LOCAL_ERROR_RESET_STREAMS))
        .keep_alive_interval(Some(H2_KEEPALIVE_INTERVAL))
        .keep_alive_timeout(H2_KEEPALIVE_TIMEOUT);
}

/// Tracks whether `AsyncWrite::poll_shutdown` completed and reclaims the inner TLS stream on
/// drop if `hyper` finished serving without shutting down, so clean closes always emit
/// `close_notify`.
pub(crate) struct ReclaimableTlsIo<S> {
    inner: Option<S>,
    shutdown_done: bool,
    reclaim: Arc<parking_lot::Mutex<Option<S>>>,
}

impl<S> ReclaimableTlsIo<S> {
    pub(crate) fn new(inner: S) -> (Self, Arc<parking_lot::Mutex<Option<S>>>) {
        let reclaim = Arc::new(parking_lot::Mutex::new(None));
        (
            Self {
                inner: Some(inner),
                shutdown_done: false,
                reclaim: Arc::clone(&reclaim),
            },
            reclaim,
        )
    }
}

impl<S> Drop for ReclaimableTlsIo<S> {
    fn drop(&mut self) {
        if !self.shutdown_done
            && Arc::strong_count(&self.reclaim) > 1
            && let Some(s) = self.inner.take()
        {
            *self.reclaim.lock() = Some(s);
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for ReclaimableTlsIo<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let Some(inner) = self.inner.as_mut() else {
            return Poll::Ready(Ok(()));
        };
        Pin::new(inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for ReclaimableTlsIo<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let Some(inner) = self.inner.as_mut() else {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "tls stream reclaimed",
            )));
        };
        Pin::new(inner).poll_write(cx, buf)
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let Some(inner) = self.inner.as_mut() else {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "tls stream reclaimed",
            )));
        };
        Pin::new(inner).poll_write_vectored(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        self.inner
            .as_ref()
            .is_some_and(AsyncWrite::is_write_vectored)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let Some(inner) = self.inner.as_mut() else {
            return Poll::Ready(Ok(()));
        };
        Pin::new(inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let Some(inner) = self.inner.as_mut() else {
            self.shutdown_done = true;
            return Poll::Ready(Ok(()));
        };
        let poll = Pin::new(inner).poll_shutdown(cx);
        if poll.is_ready() {
            self.shutdown_done = true;
        }
        poll
    }
}

pub(crate) async fn finish_reclaimed_tls_shutdown<S: AsyncWrite + Unpin>(
    reclaim: Arc<parking_lot::Mutex<Option<S>>>,
) {
    let pending = reclaim.lock().take();
    drop(reclaim);
    if let Some(mut tls) = pending {
        let _ = tokio::time::timeout(TLS_SHUTDOWN_TIMEOUT, tls.shutdown()).await;
    }
}

/// Serves plain TCP HTTP/1.1 traffic from `listener` through `pipeline` using default
/// [`IngressTransportTuning`].
pub async fn serve_http_listener(
    listener: TcpListener,
    pipeline: Arc<ProxyPipeline>,
    shutdown: watch::Receiver<bool>,
    drain: ServerDrainConfig,
) {
    serve_http_listener_with_tuning(
        listener,
        pipeline,
        shutdown,
        drain,
        IngressTransportTuning::default(),
    )
    .await;
}

/// Serves plain TCP HTTP/1.1 + HTTP/2 traffic from `listener` with explicit TCP/H2 transport
/// tuning (`TCP_NOTSENT_LOWAT`, optional `TCP_CONGESTION`, H2 `adaptive_window`).
#[allow(clippy::too_many_lines)]
pub async fn serve_http_listener_with_tuning(
    listener: TcpListener,
    pipeline: Arc<ProxyPipeline>,
    mut shutdown: watch::Receiver<bool>,
    drain: ServerDrainConfig,
    tuning: IngressTransportTuning,
) {
    let local_addr = listener
        .local_addr()
        .unwrap_or_else(|_| SocketAddr::from(([0, 0, 0, 0], 0)));
    let need_per_conn_local = local_addr.ip().is_unspecified();
    let mut auto_builder = auto::Builder::new(TokioExecutor::new());
    configure_auto_builder(&mut auto_builder, &tuning);
    let (drain_tx, drain_rx) = watch::channel(false);
    let mut accept_seq: u32 = 0;

    let mut dispatch_one = |stream: tokio::net::TcpStream, client_addr: SocketAddr| {
        if accept_seq.trailing_zeros() >= 10
            && pipeline.active_connections() >= pipeline.max_client_conns()
        {
            pipeline.evict_idle_connections();
        }
        accept_seq = accept_seq.wrapping_add(1);
        let conn_drain_rx = drain_tx.subscribe();
        if pipeline.is_direct_h1_eligible() {
            let _ = stream.set_nodelay(true);
            if tuning.tcp.congestion.is_some() {
                apply_tcp_tuning(&stream, &tuning.tcp);
            }
            let conn_guard = ConnGuard::new(Arc::clone(&pipeline));
            tokio::spawn(async move {
                serve_direct_h1_connection(
                    stream,
                    client_addr,
                    local_addr,
                    conn_drain_rx,
                    conn_guard,
                )
                .await;
            });
            return;
        }
        apply_tcp_tuning(&stream, &tuning.tcp);
        let conn_local = if need_per_conn_local {
            stream.local_addr().unwrap_or(local_addr)
        } else {
            local_addr
        };
        let conn_guard = ConnGuard::new(Arc::clone(&pipeline));
        let client_xff = format_ip_header_value(client_addr.ip());
        let pipeline_svc = Arc::clone(&pipeline);
        let svc = service_fn(move |req: Request<Incoming>| {
            let pipeline = Arc::clone(&pipeline_svc);
            let client_xff = client_xff.clone();
            async move {
                let protocol = if req.version() == http::Version::HTTP_2 {
                    IngressProtocol::Http2
                } else {
                    IngressProtocol::Http1
                };
                let conn_ctx = ConnContext {
                    client_addr,
                    local_addr: conn_local,
                    is_tls: false,
                    tls_sni: None,
                    protocol,
                };
                let (parts, body) = req.into_parts();
                let boxed = Request::from_parts(parts, BoxBody::incoming(body));
                Ok::<_, Infallible>(
                    Box::pin(pipeline.handle_with_xff(boxed, &conn_ctx, client_xff.as_ref())).await,
                )
            }
        });
        let builder = auto_builder.clone();
        let mut conn_drain_rx = conn_drain_rx;
        tokio::spawn(async move {
            let _guard = conn_guard;
            let conn = builder.serve_connection_with_upgrades(TokioIo::new(stream), svc);
            let mut conn = std::pin::pin!(conn);
            tokio::select! {
                res = &mut conn => {
                    if let Err(err) = res {
                        tracing::debug!(error = %err, %client_addr, "HTTP connection ended");
                    }
                }
                changed = conn_drain_rx.changed() => {
                    if changed.is_ok() && *conn_drain_rx.borrow() {
                        conn.as_mut().graceful_shutdown();
                        if let Err(err) = conn.await {
                            tracing::debug!(error = %err, %client_addr, "HTTP connection ended during drain");
                        }
                    }
                }
            }
        });
    };

    loop {
        if *shutdown.borrow() {
            break;
        }
        tokio::select! {
            accepted = listener.accept() => {
                match accepted {
                    Ok((stream, client_addr)) => {
                        dispatch_one(stream, client_addr);
                        let mut burst = 0usize;
                        while burst < 63 {
                            let mut cx = Context::from_waker(std::task::Waker::noop());
                            match listener.poll_accept(&mut cx) {
                                Poll::Ready(Ok((s, p))) => {
                                    burst += 1;
                                    dispatch_one(s, p);
                                }
                                _ => break,
                            }
                        }
                    }
                    Err(err) => {
                        tracing::warn!(error = %err, "HTTP accept error");
                        tokio::time::sleep(Duration::from_millis(50)).await;
                    }
                }
            }
            changed = shutdown.changed() => {
                if changed.is_err() || *shutdown.borrow() {
                    break;
                }
            }
        }
    }

    drop(listener);
    drop(drain_rx);
    drain_watch(drain_tx, drain.drain_timeout).await;
}

/// Serves an already-accepted plain TCP `tokio::net::TcpStream` using the direct zero-`HeaderMap`
/// HTTP/1.1 path when eligible, falling back losslessly to Hyper `auto::Builder`.
pub async fn serve_accepted_http_tcp_stream_with_tuning(
    stream: tokio::net::TcpStream,
    client_addr: SocketAddr,
    local_addr: SocketAddr,
    pipeline: Arc<ProxyPipeline>,
    conn_drain_rx: watch::Receiver<bool>,
    tuning: &IngressTransportTuning,
) {
    if pipeline.is_direct_h1_eligible() {
        let _ = stream.set_nodelay(true);
        if tuning.tcp.congestion.is_some() {
            apply_tcp_tuning(&stream, &tuning.tcp);
        }
        let conn_guard = ConnGuard::new(pipeline);
        serve_direct_h1_connection(stream, client_addr, local_addr, conn_drain_rx, conn_guard)
            .await;
        return;
    }
    apply_tcp_tuning(&stream, &tuning.tcp);
    let conn_local = if local_addr.ip().is_unspecified() {
        stream.local_addr().unwrap_or(local_addr)
    } else {
        local_addr
    };
    serve_http_stream_with_tuning(
        stream,
        client_addr,
        conn_local,
        pipeline,
        conn_drain_rx,
        tuning,
    )
    .await;
}

/// Serves a single pre-accepted plain HTTP/1.1/HTTP/2 stream using default
/// [`IngressTransportTuning`].
pub async fn serve_http_stream<S>(
    stream: S,
    client_addr: SocketAddr,
    local_addr: SocketAddr,
    pipeline: Arc<ProxyPipeline>,
    shutdown: watch::Receiver<bool>,
) where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    serve_http_stream_with_tuning(
        stream,
        client_addr,
        local_addr,
        pipeline,
        shutdown,
        &IngressTransportTuning::default(),
    )
    .await;
}

/// Serves a single pre-accepted plain HTTP/1.1/HTTP/2 stream with explicit H2 window tuning.
pub async fn serve_http_stream_with_tuning<S>(
    stream: S,
    client_addr: SocketAddr,
    local_addr: SocketAddr,
    pipeline: Arc<ProxyPipeline>,
    mut shutdown: watch::Receiver<bool>,
    tuning: &IngressTransportTuning,
) where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let mut builder = auto::Builder::new(TokioExecutor::new());
    configure_auto_builder(&mut builder, tuning);
    let _guard = ConnGuard::new(Arc::clone(&pipeline));
    let client_xff = format_ip_header_value(client_addr.ip());
    let pipeline_svc = Arc::clone(&pipeline);
    let svc = service_fn(move |req: Request<Incoming>| {
        let pipeline = Arc::clone(&pipeline_svc);
        let client_xff = client_xff.clone();
        async move {
            let protocol = if req.version() == http::Version::HTTP_2 {
                IngressProtocol::Http2
            } else {
                IngressProtocol::Http1
            };
            let conn_ctx = ConnContext {
                client_addr,
                local_addr,
                is_tls: false,
                tls_sni: None,
                protocol,
            };
            let (parts, body) = req.into_parts();
            let boxed = Request::from_parts(parts, BoxBody::incoming(body));
            Ok::<_, Infallible>(
                Box::pin(pipeline.handle_with_xff(boxed, &conn_ctx, client_xff.as_ref())).await,
            )
        }
    });
    let mut conn =
        std::pin::pin!(builder.serve_connection_with_upgrades(TokioIo::new(stream), svc));
    tokio::select! {
        res = &mut conn => {
            if let Err(err) = res {
                tracing::debug!(error = %err, %client_addr, "handed-over HTTP stream ended");
            }
        }
        changed = shutdown.changed() => {
            if changed.is_ok() && *shutdown.borrow() {
                conn.as_mut().graceful_shutdown();
                let _ = conn.await;
            }
        }
    }
}

/// Serves a single pre-accepted TLS stream using default [`IngressTransportTuning`].
pub async fn serve_https_stream<S>(
    stream: S,
    client_addr: SocketAddr,
    local_addr: SocketAddr,
    tls_state: Arc<TlsIngressState>,
    pipeline: Arc<ProxyPipeline>,
    shutdown: watch::Receiver<bool>,
) where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    serve_https_stream_with_tuning(
        stream,
        client_addr,
        local_addr,
        tls_state,
        pipeline,
        shutdown,
        &IngressTransportTuning::default(),
    )
    .await;
}

/// Serves a single pre-accepted TLS stream with explicit H2 window tuning.
pub async fn serve_https_stream_with_tuning<S>(
    stream: S,
    client_addr: SocketAddr,
    local_addr: SocketAddr,
    tls_state: Arc<TlsIngressState>,
    pipeline: Arc<ProxyPipeline>,
    shutdown: watch::Receiver<bool>,
    tuning: &IngressTransportTuning,
) where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let tls_stream = match tls_state
        .accept_tls_stream(stream, Some(local_addr.ip()))
        .await
    {
        Ok(s) => s,
        Err(err) => {
            tracing::debug!(error = %err, %client_addr, "handed-over TLS accept error");
            return;
        }
    };
    serve_accepted_tls_stream_with_tuning(
        tls_stream,
        client_addr,
        local_addr,
        pipeline,
        shutdown,
        tuning,
    )
    .await;
}

/// Serves an already-accepted TLS stream using default [`IngressTransportTuning`].
pub async fn serve_accepted_tls_stream<S>(
    tls_stream: nozdormu_edge_tls::TlsStream<S>,
    client_addr: SocketAddr,
    local_addr: SocketAddr,
    pipeline: Arc<ProxyPipeline>,
    shutdown: watch::Receiver<bool>,
) where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    serve_accepted_tls_stream_with_tuning(
        tls_stream,
        client_addr,
        local_addr,
        pipeline,
        shutdown,
        &IngressTransportTuning::default(),
    )
    .await;
}

/// Serves an already-accepted TCP `tokio_rustls::server::TlsStream<TcpStream>` (HTTP/1.1 or
/// HTTP/2 via ALPN) using the direct zero-`HeaderMap` H1 path when eligible.
pub async fn serve_accepted_tls_tcp_stream_with_tuning(
    tls_stream: nozdormu_edge_tls::TlsStream<tokio::net::TcpStream>,
    client_addr: SocketAddr,
    local_addr: SocketAddr,
    pipeline: Arc<ProxyPipeline>,
    shutdown: watch::Receiver<bool>,
    tuning: &IngressTransportTuning,
) {
    let (_, session) = tls_stream.get_ref();
    let is_h2 = session.alpn_protocol() == Some(b"h2");
    let tls_sni = session.server_name().map(str::to_owned);
    if !is_h2 && pipeline.is_direct_h1_eligible() && !pipeline.has_automatic_https() {
        let conn_guard = ConnGuard::new(pipeline);
        Box::pin(serve_direct_h1_tls_connection(
            tls_stream,
            client_addr,
            local_addr,
            tls_sni,
            shutdown,
            conn_guard,
        ))
        .await;
        return;
    }
    if is_h2 && pipeline.hooks().is_none() {
        let conn_guard = ConnGuard::new(pipeline);
        if conn_guard.pipeline().is_direct_h2_fast_eligible() {
            Box::pin(serve_zero_alloc_h2_tls_connection(
                tls_stream,
                client_addr,
                local_addr,
                tls_sni,
                shutdown,
                tuning,
                conn_guard,
            ))
            .await;
            return;
        }
        Box::pin(serve_direct_h2_tls_connection(
            tls_stream,
            client_addr,
            local_addr,
            tls_sni,
            shutdown,
            tuning,
            conn_guard,
        ))
        .await;
        return;
    }
    serve_accepted_tls_stream_with_tuning(
        tls_stream,
        client_addr,
        local_addr,
        pipeline,
        shutdown,
        tuning,
    )
    .await;
}

/// Serves an already-accepted `tokio_rustls::server::TlsStream` (HTTP/1.1 or HTTP/2 via ALPN)
/// with explicit H2 window tuning.
pub async fn serve_accepted_tls_stream_with_tuning<S>(
    tls_stream: nozdormu_edge_tls::TlsStream<S>,
    client_addr: SocketAddr,
    local_addr: SocketAddr,
    pipeline: Arc<ProxyPipeline>,
    mut shutdown: watch::Receiver<bool>,
    tuning: &IngressTransportTuning,
) where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let _guard = ConnGuard::new(Arc::clone(&pipeline));
    let (_, session) = tls_stream.get_ref();
    let tls_sni = session.server_name().map(str::to_owned);
    let is_h2 = session.alpn_protocol() == Some(b"h2");
    let client_xff = format_ip_header_value(client_addr.ip());
    let svc = service_fn(move |req: Request<Incoming>| {
        let pipeline = Arc::clone(&pipeline);
        let tls_sni = tls_sni.clone();
        let client_xff = client_xff.clone();
        async move {
            let protocol = if is_h2 || req.version() == http::Version::HTTP_2 {
                IngressProtocol::Http2
            } else {
                IngressProtocol::Http1
            };
            let conn_ctx = ConnContext {
                client_addr,
                local_addr,
                is_tls: true,
                tls_sni,
                protocol,
            };
            let (parts, body) = req.into_parts();
            let boxed = Request::from_parts(parts, BoxBody::incoming(body));
            Ok::<_, Infallible>(
                Box::pin(pipeline.handle_with_xff(boxed, &conn_ctx, client_xff.as_ref())).await,
            )
        }
    });
    if is_h2 {
        let mut h2 = http2::Builder::new(TokioExecutor::new());
        configure_h2_builder(&mut h2, tuning);
        let (tracked, reclaim) = ReclaimableTlsIo::new(tls_stream);
        {
            let mut conn = std::pin::pin!(h2.serve_connection(TokioIo::new(tracked), svc));
            tokio::select! {
                res = &mut conn => {
                    if let Err(err) = res {
                        tracing::debug!(error = %err, %client_addr, "handed-over HTTPS h2 stream ended");
                    }
                }
                changed = shutdown.changed() => {
                    if changed.is_ok() && *shutdown.borrow() {
                        conn.as_mut().graceful_shutdown();
                        let _ = conn.await;
                    }
                }
            }
        }
        finish_reclaimed_tls_shutdown(reclaim).await;
    } else {
        let h1 = plain_h1_builder();
        let (tracked, reclaim) = ReclaimableTlsIo::new(tls_stream);
        {
            let mut conn = std::pin::pin!(
                h1.serve_connection(TokioIo::new(tracked), svc)
                    .with_upgrades()
            );
            tokio::select! {
                res = &mut conn => {
                    if let Err(err) = res {
                        tracing::debug!(error = %err, %client_addr, "handed-over HTTPS h1 stream ended");
                    }
                }
                changed = shutdown.changed() => {
                    if changed.is_ok() && *shutdown.borrow() {
                        conn.as_mut().graceful_shutdown();
                        let _ = conn.await;
                    }
                }
            }
        }
        finish_reclaimed_tls_shutdown(reclaim).await;
    }
}

/// Serves TLS-terminated HTTP/1.1 + HTTP/2 traffic using default [`IngressTransportTuning`].
pub async fn serve_https_listener(
    listener: TcpListener,
    tls_state: Arc<TlsIngressState>,
    pipeline: Arc<ProxyPipeline>,
    shutdown: watch::Receiver<bool>,
    drain: ServerDrainConfig,
) {
    serve_https_listener_with_tuning(
        listener,
        tls_state,
        pipeline,
        shutdown,
        drain,
        IngressTransportTuning::default(),
    )
    .await;
}

/// Serves TLS-terminated HTTP/1.1 + HTTP/2 traffic from `listener` with explicit TCP/H2 tuning.
#[allow(clippy::too_many_lines)]
pub async fn serve_https_listener_with_tuning(
    listener: TcpListener,
    tls_state: Arc<TlsIngressState>,
    pipeline: Arc<ProxyPipeline>,
    mut shutdown: watch::Receiver<bool>,
    drain: ServerDrainConfig,
    tuning: IngressTransportTuning,
) {
    let local_addr = listener
        .local_addr()
        .unwrap_or_else(|_| SocketAddr::from(([0, 0, 0, 0], 0)));
    let need_per_conn_local = local_addr.ip().is_unspecified();
    let h1 = plain_h1_builder();
    let mut h2 = http2::Builder::new(TokioExecutor::new());
    configure_h2_builder(&mut h2, &tuning);
    let (drain_tx, drain_rx) = watch::channel(false);

    loop {
        if *shutdown.borrow() {
            break;
        }
        tokio::select! {
            accepted = listener.accept() => {
                match accepted {
                    Ok((tcp_stream, client_addr)) => {
                        if pipeline.active_connections() >= pipeline.max_client_conns() {
                            pipeline.evict_idle_connections();
                        }
                        apply_tcp_tuning(&tcp_stream, &tuning.tcp);
                        let conn_local = if need_per_conn_local {
                            tcp_stream.local_addr().unwrap_or(local_addr)
                        } else {
                            local_addr
                        };
                        let tls_state = Arc::clone(&tls_state);
                        let pipeline = Arc::clone(&pipeline);
                        let h1 = h1.clone();
                        let h2 = h2.clone();
                        let mut conn_drain_rx = drain_tx.subscribe();

                        let conn_tuning = tuning.clone();
                        tokio::spawn(async move {
                            let conn_guard = ConnGuard::new(pipeline);
                            let tls_stream = match tokio::time::timeout(
                                TLS_HANDSHAKE_TIMEOUT,
                                tls_state.accept_tls(tcp_stream),
                            )
                            .await
                            {
                                Ok(Ok(stream)) => stream,
                                Ok(Err(err)) => {
                                    tracing::debug!(error = %err, %client_addr, "TLS accept error");
                                    return;
                                }
                                Err(_) => {
                                    tracing::debug!(%client_addr, "TLS handshake timed out");
                                    return;
                                }
                            };
                            let (_, session) = tls_stream.get_ref();
                            let tls_sni = session.server_name().map(str::to_owned);
                            let is_h2 = session.alpn_protocol() == Some(b"h2");
                            if !is_h2
                                && conn_guard.pipeline().is_direct_h1_eligible()
                                && !conn_guard.pipeline().has_automatic_https()
                            {
                                Box::pin(serve_direct_h1_tls_connection(
                                    tls_stream,
                                    client_addr,
                                    conn_local,
                                    tls_sni,
                                    conn_drain_rx,
                                    conn_guard,
                                ))
                                .await;
                                return;
                            }
                            if is_h2 && conn_guard.pipeline().hooks().is_none() {
                                if conn_guard.pipeline().is_direct_h2_fast_eligible() {
                                    Box::pin(serve_zero_alloc_h2_tls_connection(
                                        tls_stream,
                                        client_addr,
                                        conn_local,
                                        tls_sni,
                                        conn_drain_rx,
                                        &conn_tuning,
                                        conn_guard,
                                    ))
                                    .await;
                                    return;
                                }
                                Box::pin(serve_direct_h2_tls_connection(
                                    tls_stream,
                                    client_addr,
                                    conn_local,
                                    tls_sni,
                                    conn_drain_rx,
                                    &conn_tuning,
                                    conn_guard,
                                ))
                                .await;
                                return;
                            }
                            let pipeline_svc = Arc::clone(conn_guard.pipeline());
                            let _guard = conn_guard;
                            let client_xff = format_ip_header_value(client_addr.ip());

                            let svc = service_fn(move |req: Request<Incoming>| {
                                let pipeline = Arc::clone(&pipeline_svc);
                                let tls_sni = tls_sni.clone();
                                let client_xff = client_xff.clone();
                                async move {
                                    let protocol = if is_h2 || req.version() == http::Version::HTTP_2 {
                                        IngressProtocol::Http2
                                    } else {
                                        IngressProtocol::Http1
                                    };
                                    let conn_ctx = ConnContext {
                                        client_addr,
                                        local_addr: conn_local,
                                        is_tls: true,
                                        tls_sni,
                                        protocol,
                                    };
                                    let (parts, body) = req.into_parts();
                                    let boxed = Request::from_parts(parts, BoxBody::incoming(body));
                                    Ok::<_, Infallible>(
                                        Box::pin(pipeline.handle_with_xff(
                                            boxed,
                                            &conn_ctx,
                                            client_xff.as_ref(),
                                        ))
                                        .await,
                                    )
                                }
                            });

                            if is_h2 {
                                let (tracked, reclaim) = ReclaimableTlsIo::new(tls_stream);
                                {
                                    let mut conn =
                                        std::pin::pin!(h2.serve_connection(TokioIo::new(tracked), svc));
                                    tokio::select! {
                                        res = &mut conn => {
                                            if let Err(err) = res {
                                                tracing::debug!(error = %err, %client_addr, "HTTPS h2 connection ended");
                                            }
                                        }
                                        changed = conn_drain_rx.changed() => {
                                            if changed.is_ok() && *conn_drain_rx.borrow() {
                                                conn.as_mut().graceful_shutdown();
                                                if let Err(err) = conn.await {
                                                    tracing::debug!(error = %err, %client_addr, "HTTPS h2 connection ended during drain");
                                                }
                                            }
                                        }
                                    }
                                }
                                finish_reclaimed_tls_shutdown(reclaim).await;
                            } else {
                                let (tracked, reclaim) = ReclaimableTlsIo::new(tls_stream);
                                {
                                    let mut conn = std::pin::pin!(
                                        h1.serve_connection(TokioIo::new(tracked), svc)
                                            .with_upgrades()
                                    );
                                    tokio::select! {
                                        res = &mut conn => {
                                            if let Err(err) = res {
                                                tracing::debug!(error = %err, %client_addr, "HTTPS h1 connection ended");
                                            }
                                        }
                                        changed = conn_drain_rx.changed() => {
                                            if changed.is_ok() && *conn_drain_rx.borrow() {
                                                conn.as_mut().graceful_shutdown();
                                                if let Err(err) = conn.await {
                                                    tracing::debug!(error = %err, %client_addr, "HTTPS h1 connection ended during drain");
                                                }
                                            }
                                        }
                                    }
                                }
                                finish_reclaimed_tls_shutdown(reclaim).await;
                            }
                        });
                    }
                    Err(err) => {
                        tracing::warn!(error = %err, "HTTPS accept error");
                        tokio::time::sleep(Duration::from_millis(50)).await;
                    }
                }
            }
            changed = shutdown.changed() => {
                if changed.is_err() || *shutdown.borrow() {
                    break;
                }
            }
        }
    }

    drop(listener);
    drop(drain_rx);
    drain_watch(drain_tx, drain.drain_timeout).await;
}

pub(crate) struct ConnGuard {
    pipeline: Arc<ProxyPipeline>,
}

impl ConnGuard {
    #[inline]
    pub(crate) fn new(pipeline: Arc<ProxyPipeline>) -> Self {
        pipeline.connection_opened();
        Self { pipeline }
    }

    #[inline]
    pub(crate) const fn pipeline(&self) -> &Arc<ProxyPipeline> {
        &self.pipeline
    }
}

impl Drop for ConnGuard {
    fn drop(&mut self) {
        self.pipeline.connection_closed();
    }
}

async fn drain_watch(drain_tx: watch::Sender<bool>, timeout: Duration) {
    let _ = drain_tx.send(true);
    tokio::select! {
        () = drain_tx.closed() => {
            tracing::info!("all in-flight connections drained cleanly");
        }
        () = tokio::time::sleep(timeout) => {
            tracing::warn!(timeout_secs = timeout.as_secs_f64(), "graceful drain timed out");
        }
    }
}
