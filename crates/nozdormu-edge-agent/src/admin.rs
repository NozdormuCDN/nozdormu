//! Lightweight admin HTTP server exposing Prometheus `GET /metrics` and `GET /healthz`.

use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Duration;

use bytes::Bytes;
use http::header::CONTENT_TYPE;
use http::{Method, Request, Response, StatusCode};
use http_body_util::{BodyExt as _, Full};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto;
use tokio::net::TcpListener;
use tokio::sync::watch;
use tokio::task::JoinHandle;

use crate::config::AdminServerConfig;
use crate::error::AgentError;
use crate::metrics::MetricsRegistry;

type BoxBody = http_body_util::combinators::BoxBody<Bytes, Infallible>;

/// Shared cluster sync status exposed on `GET /healthz`.
#[derive(Debug, Default)]
pub struct AgentStatus {
    /// Latest applied configuration revision.
    pub applied_rev: AtomicU64,
    /// Whether the outbound `WatchHub` mTLS stream is currently connected.
    pub connected: AtomicBool,
}

/// Handle to the running Prometheus `/metrics` & `/healthz` admin listener.
#[derive(Debug)]
pub struct AdminServerHandle {
    listen_addr: SocketAddr,
    shutdown_tx: watch::Sender<bool>,
    task: JoinHandle<()>,
}

impl AdminServerHandle {
    /// Returns the actual bound admin HTTP socket address.
    #[must_use]
    pub const fn listen_addr(&self) -> SocketAddr {
        self.listen_addr
    }

    /// Signals the admin server to stop accepting new connections and waits for completion.
    pub async fn shutdown(self) {
        let _ = self.shutdown_tx.send(true);
        let _ = self.task.await;
    }
}

/// Spawns the Prometheus `/metrics` and `/healthz` HTTP server on `config.listen_addr`.
///
/// # Errors
///
/// Returns [`AgentError::Io`] if binding the TCP listener fails.
pub async fn spawn_admin_server(
    config: AdminServerConfig,
    metrics: Arc<MetricsRegistry>,
    status: Arc<AgentStatus>,
) -> Result<AdminServerHandle, AgentError> {
    let listener = TcpListener::bind(config.listen_addr).await?;
    let listen_addr = listener.local_addr()?;
    let (shutdown_tx, mut shutdown_rx) = watch::channel(false);

    let task = tokio::spawn(async move {
        let builder = auto::Builder::new(TokioExecutor::new());
        loop {
            tokio::select! {
                biased;
                changed = shutdown_rx.changed() => {
                    if changed.is_err() || *shutdown_rx.borrow() {
                        break;
                    }
                }
                accepted = listener.accept() => {
                    match accepted {
                        Ok((stream, _peer)) => {
                            let _ = stream.set_nodelay(true);
                            let metrics = Arc::clone(&metrics);
                            let status = Arc::clone(&status);
                            let builder = builder.clone();
                            tokio::spawn(async move {
                                let svc = service_fn(move |req: Request<Incoming>| {
                                    let metrics = Arc::clone(&metrics);
                                    let status = Arc::clone(&status);
                                    async move {
                                        Ok::<_, Infallible>(handle_admin_request(
                                            &metrics,
                                            &status,
                                            &req,
                                        ))
                                    }
                                });
                                let _ = builder
                                    .serve_connection(TokioIo::new(stream), svc)
                                    .await;
                            });
                        }
                        Err(err) => {
                            tracing::warn!(error = %err, "admin HTTP accept error");
                            tokio::time::sleep(Duration::from_millis(50)).await;
                        }
                    }
                }
            }
        }
    });

    Ok(AdminServerHandle {
        listen_addr,
        shutdown_tx,
        task,
    })
}

fn handle_admin_request(
    metrics: &MetricsRegistry,
    status: &AgentStatus,
    req: &Request<Incoming>,
) -> Response<BoxBody> {
    if req.method() != Method::GET {
        return text_response(StatusCode::METHOD_NOT_ALLOWED, "method not allowed");
    }

    match req.uri().path() {
        "/metrics" => {
            let body = metrics.render_prometheus();
            let mut resp = Response::new(Full::new(Bytes::from(body)).boxed());
            *resp.status_mut() = StatusCode::OK;
            resp.headers_mut().insert(
                CONTENT_TYPE,
                http::HeaderValue::from_static("text/plain; version=0.0.4; charset=utf-8"),
            );
            resp
        }
        "/healthz" => {
            let payload = serde_json::json!({
                "status": "ok",
                "applied_rev": status.applied_rev.load(Ordering::Relaxed),
                "connected": status.connected.load(Ordering::Relaxed),
            });
            let json = serde_json::to_vec(&payload).unwrap_or_else(|_| b"{}".to_vec());
            let mut resp = Response::new(Full::new(Bytes::from(json)).boxed());
            *resp.status_mut() = StatusCode::OK;
            resp.headers_mut().insert(
                CONTENT_TYPE,
                http::HeaderValue::from_static("application/json"),
            );
            resp
        }
        _ => text_response(StatusCode::NOT_FOUND, "not found"),
    }
}

fn text_response(status: StatusCode, msg: &'static str) -> Response<BoxBody> {
    let mut resp = Response::new(Full::new(Bytes::from_static(msg.as_bytes())).boxed());
    *resp.status_mut() = status;
    resp.headers_mut().insert(
        CONTENT_TYPE,
        http::HeaderValue::from_static("text/plain; charset=utf-8"),
    );
    resp
}
