//! TCP HTTP/1.1 + HTTP/2 ingress server helpers using direct unboxed `hyper` HTTP/1.1 and HTTP/2
//! builders with graceful connection draining.

use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use http::Request;
use hyper::body::Incoming;
use hyper::server::conn::{http1, http2};
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto;
use nozdormu_edge_tls::TlsIngressState;
use nozdormu_edge_upstream::BoxBody;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpListener;
use tokio::sync::watch;

use crate::direct_ingress_h1::serve_direct_h1_connection;
use crate::headers::format_ip_header_value;
use crate::pipeline::{ConnContext, IngressProtocol, ProxyPipeline};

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
    http1::Builder::new()
}

/// Serves plain TCP HTTP/1.1 traffic from `listener` through `pipeline` until `shutdown` becomes
/// `true`, then drains active connections up to `drain.drain_timeout`.
#[allow(clippy::too_many_lines)]
pub async fn serve_http_listener(
    listener: TcpListener,
    pipeline: Arc<ProxyPipeline>,
    mut shutdown: watch::Receiver<bool>,
    drain: ServerDrainConfig,
) {
    let local_addr = listener
        .local_addr()
        .unwrap_or_else(|_| SocketAddr::from(([0, 0, 0, 0], 0)));
    let need_per_conn_local = local_addr.ip().is_unspecified();
    let auto_builder = auto::Builder::new(TokioExecutor::new());
    let (drain_tx, drain_rx) = watch::channel(false);

    loop {
        if *shutdown.borrow() {
            break;
        }
        tokio::select! {
            accepted = listener.accept() => {
                match accepted {
                    Ok((stream, client_addr)) => {
                        let _ = stream.set_nodelay(true);
                        let conn_local = if need_per_conn_local {
                            stream.local_addr().unwrap_or(local_addr)
                        } else {
                            local_addr
                        };
                        let conn_guard = ConnGuard::new(Arc::clone(&pipeline));
                        let conn_drain_rx = drain_tx.subscribe();
                        if pipeline.is_direct_h1_eligible() {
                            let pipeline_direct = Arc::clone(&pipeline);
                            tokio::spawn(serve_direct_h1_connection(
                                stream,
                                client_addr,
                                conn_local,
                                pipeline_direct,
                                conn_drain_rx,
                                conn_guard,
                            ));
                            continue;
                        }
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
                                    Box::pin(pipeline.handle_with_xff(
                                        boxed,
                                        &conn_ctx,
                                        client_xff.as_ref(),
                                    ))
                                    .await,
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

/// Serves a single pre-accepted plain HTTP/1.1 stream (such as a socket handed over from a
/// `Front` router process) until EOF or `shutdown`.
pub async fn serve_http_stream<S>(
    stream: S,
    client_addr: SocketAddr,
    local_addr: SocketAddr,
    pipeline: Arc<ProxyPipeline>,
    mut shutdown: watch::Receiver<bool>,
) where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let builder = auto::Builder::new(TokioExecutor::new());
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

/// Serves a single pre-accepted TLS stream (such as a `Front`-passed socket) through `tls_state`
/// and `pipeline` until EOF or `shutdown`.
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
    serve_accepted_tls_stream(tls_stream, client_addr, local_addr, pipeline, shutdown).await;
}

/// Serves an already-accepted `tokio_rustls::server::TlsStream` (HTTP/1.1 or HTTP/2 via ALPN)
/// through `pipeline` until EOF or `shutdown`.
pub async fn serve_accepted_tls_stream<S>(
    tls_stream: nozdormu_edge_tls::TlsStream<S>,
    client_addr: SocketAddr,
    local_addr: SocketAddr,
    pipeline: Arc<ProxyPipeline>,
    mut shutdown: watch::Receiver<bool>,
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
        let h2 = http2::Builder::new(TokioExecutor::new());
        let mut conn = std::pin::pin!(h2.serve_connection(TokioIo::new(tls_stream), svc));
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
    } else {
        let h1 = plain_h1_builder();
        let mut conn = std::pin::pin!(
            h1.serve_connection(TokioIo::new(tls_stream), svc)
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
}

/// Serves TLS-terminated HTTP/1.1 + HTTP/2 traffic from `listener` using `tls_state` and
/// `pipeline` until `shutdown` becomes `true`, then drains active connections.
#[allow(clippy::too_many_lines)]
pub async fn serve_https_listener(
    listener: TcpListener,
    tls_state: Arc<TlsIngressState>,
    pipeline: Arc<ProxyPipeline>,
    mut shutdown: watch::Receiver<bool>,
    drain: ServerDrainConfig,
) {
    let local_addr = listener
        .local_addr()
        .unwrap_or_else(|_| SocketAddr::from(([0, 0, 0, 0], 0)));
    let need_per_conn_local = local_addr.ip().is_unspecified();
    let h1 = plain_h1_builder();
    let h2 = http2::Builder::new(TokioExecutor::new());
    let (drain_tx, drain_rx) = watch::channel(false);

    loop {
        if *shutdown.borrow() {
            break;
        }
        tokio::select! {
            accepted = listener.accept() => {
                match accepted {
                    Ok((tcp_stream, client_addr)) => {
                        let _ = tcp_stream.set_nodelay(true);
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

                        tokio::spawn(async move {
                            let _guard = ConnGuard::new(Arc::clone(&pipeline));
                            let tls_stream = match tls_state.accept_tls(tcp_stream).await {
                                Ok(stream) => stream,
                                Err(err) => {
                                    tracing::debug!(error = %err, %client_addr, "TLS accept error");
                                    return;
                                }
                            };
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
                                let mut conn =
                                    std::pin::pin!(h2.serve_connection(TokioIo::new(tls_stream), svc));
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
                            } else {
                                let mut conn = std::pin::pin!(
                                    h1.serve_connection(TokioIo::new(tls_stream), svc)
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
