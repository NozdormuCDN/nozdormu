//! TCP HTTP/1.1 + HTTP/2 ingress server helper built on `hyper_util::server::conn::auto::Builder`
//! with graceful connection draining.

use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use http::Request;
use http_body_util::BodyExt as _;
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto;
use hyper_util::server::graceful::GracefulShutdown;
use nozdormu_edge_tls::TlsIngressState;
use nozdormu_edge_upstream::UpstreamError;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpListener;
use tokio::sync::watch;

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

/// Serves plain TCP HTTP/1.1 + HTTP/2 (h2c) traffic from `listener` through `pipeline` until
/// `shutdown` becomes `true`, then drains active connections up to `drain.drain_timeout`.
pub async fn serve_http_listener(
    listener: TcpListener,
    pipeline: Arc<ProxyPipeline>,
    mut shutdown: watch::Receiver<bool>,
    drain: ServerDrainConfig,
) {
    let local_addr = listener
        .local_addr()
        .unwrap_or_else(|_| SocketAddr::from(([0, 0, 0, 0], 0)));
    let builder = auto::Builder::new(TokioExecutor::new());
    let graceful = GracefulShutdown::new();

    loop {
        if *shutdown.borrow() {
            break;
        }
        tokio::select! {
            accepted = listener.accept() => {
                match accepted {
                    Ok((stream, client_addr)) => {
                        let _ = stream.set_nodelay(true);
                        let conn_local = stream.local_addr().unwrap_or(local_addr);
                        let conn_guard = ConnGuard::new(Arc::clone(&pipeline));
                        let pipeline_svc = Arc::clone(&pipeline);
                        let svc = service_fn(move |req: Request<Incoming>| {
                            let pipeline = Arc::clone(&pipeline_svc);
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
                                let boxed = Request::from_parts(
                                    parts,
                                    body.map_err(UpstreamError::Hyper).boxed(),
                                );
                                Ok::<_, Infallible>(pipeline.handle(boxed, &conn_ctx).await)
                            }
                        });
                        let conn = builder.serve_connection_with_upgrades(TokioIo::new(stream), svc);
                        let watched = graceful.watch(conn.into_owned());
                        tokio::spawn(async move {
                            let _guard = conn_guard;
                            if let Err(err) = watched.await {
                                tracing::debug!(error = %err, %client_addr, "HTTP connection ended");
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
    drain_graceful(graceful, drain.drain_timeout).await;
}

/// Serves a single pre-accepted plain HTTP/1.1 + HTTP/2 stream (such as a socket handed over
/// from a `Front` router process) until EOF or `shutdown`.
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
    let pipeline_svc = Arc::clone(&pipeline);
    let svc = service_fn(move |req: Request<Incoming>| {
        let pipeline = Arc::clone(&pipeline_svc);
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
            let boxed = Request::from_parts(parts, body.map_err(UpstreamError::Hyper).boxed());
            Ok::<_, Infallible>(pipeline.handle(boxed, &conn_ctx).await)
        }
    });
    let mut conn = std::pin::pin!(
        builder
            .serve_connection_with_upgrades(TokioIo::new(stream), svc)
            .into_owned()
    );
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
    mut shutdown: watch::Receiver<bool>,
) where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let builder = auto::Builder::new(TokioExecutor::new());
    let _guard = ConnGuard::new(Arc::clone(&pipeline));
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
    let (_, session) = tls_stream.get_ref();
    let tls_sni = session.server_name().map(str::to_owned);
    let is_h2 = session.alpn_protocol() == Some(b"h2");
    let svc = service_fn(move |req: Request<Incoming>| {
        let pipeline = Arc::clone(&pipeline);
        let tls_sni = tls_sni.clone();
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
            let boxed = Request::from_parts(parts, body.map_err(UpstreamError::Hyper).boxed());
            Ok::<_, Infallible>(pipeline.handle(boxed, &conn_ctx).await)
        }
    });
    let mut conn = std::pin::pin!(
        builder
            .serve_connection_with_upgrades(TokioIo::new(tls_stream), svc)
            .into_owned()
    );
    tokio::select! {
        res = &mut conn => {
            if let Err(err) = res {
                tracing::debug!(error = %err, %client_addr, "handed-over HTTPS stream ended");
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

/// Serves TLS-terminated HTTP/1.1 + HTTP/2 traffic from `listener` using `tls_state` and
/// `pipeline` until `shutdown` becomes `true`, then drains active connections.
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
    let builder = auto::Builder::new(TokioExecutor::new());
    let graceful = GracefulShutdown::new();

    loop {
        if *shutdown.borrow() {
            break;
        }
        tokio::select! {
            accepted = listener.accept() => {
                match accepted {
                    Ok((tcp_stream, client_addr)) => {
                        let _ = tcp_stream.set_nodelay(true);
                        let conn_local = tcp_stream.local_addr().unwrap_or(local_addr);
                        let tls_state = Arc::clone(&tls_state);
                        let pipeline = Arc::clone(&pipeline);
                        let builder = builder.clone();
                        let watcher = graceful.watcher();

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

                            let svc = service_fn(move |req: Request<Incoming>| {
                                let pipeline = Arc::clone(&pipeline);
                                let tls_sni = tls_sni.clone();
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
                                    let boxed = Request::from_parts(
                                        parts,
                                        body.map_err(UpstreamError::Hyper).boxed(),
                                    );
                                    Ok::<_, Infallible>(pipeline.handle(boxed, &conn_ctx).await)
                                }
                            });

                            let conn = builder
                                .serve_connection_with_upgrades(TokioIo::new(tls_stream), svc);
                            let tracked_conn = watcher.watch(conn.into_owned());
                            if let Err(err) = tracked_conn.await {
                                tracing::debug!(error = %err, %client_addr, "HTTPS connection ended");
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
    drain_graceful(graceful, drain.drain_timeout).await;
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

async fn drain_graceful(graceful: GracefulShutdown, timeout: Duration) {
    tokio::select! {
        () = graceful.shutdown() => {
            tracing::info!("all in-flight connections drained cleanly");
        }
        () = tokio::time::sleep(timeout) => {
            tracing::warn!(timeout_secs = timeout.as_secs_f64(), "graceful drain timed out");
        }
    }
}
