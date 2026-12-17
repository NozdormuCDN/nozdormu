//! Admin `HTTP` endpoint serving `Prometheus` `/metrics` and `JSON` `/healthz`.

use std::convert::Infallible;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use http::header::CONTENT_TYPE;
use http::{HeaderValue, Method, Request, Response, StatusCode};
use http_body_util::combinators::BoxBody;
use http_body_util::{BodyExt as _, Full};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto;
use hyper_util::server::graceful::GracefulShutdown;
use nozdormu_dns_gslb::AuthoritativeEngine;
use nozdormu_proto::{ObservationSessionRegistry, current_open_fds};
use serde::Serialize;
use tokio::net::TcpListener;
use tokio::sync::watch;
use tokio::task::JoinHandle;
use tracing::{debug, warn};

use crate::drain::DrainTracker;
use crate::metrics::{ServerMetrics, render_prometheus_metrics};
use crate::rrl::ShardedRrlLimiter;

type AdminBody = BoxBody<Bytes, Infallible>;

/// Enabled transport protocol flags reported by `GET /healthz`.
#[derive(Debug, Clone, Copy, Serialize)]
#[allow(clippy::struct_excessive_bools)]
pub(crate) struct HealthzProtocols {
    pub(crate) udp: bool,
    pub(crate) tcp: bool,
    pub(crate) dot: bool,
    pub(crate) doh: bool,
}

#[derive(Debug, Serialize)]
struct HealthzResponse {
    status: &'static str,
    revision: u64,
    zones_count: usize,
    protocols: HealthzProtocols,
}

pub(crate) fn spawn_admin_listener(
    listener: TcpListener,
    engine: Arc<AuthoritativeEngine>,
    metrics: Arc<ServerMetrics>,
    rrl: Arc<ShardedRrlLimiter>,
    protocols: HealthzProtocols,
    drain: Arc<DrainTracker>,
    mut shutdown: watch::Receiver<bool>,
) -> JoinHandle<()> {
    let obs = Arc::new(ObservationSessionRegistry::new());
    tokio::spawn(async move {
        let builder = auto::Builder::new(TokioExecutor::new());
        let graceful = GracefulShutdown::new();

        loop {
            if *shutdown.borrow() {
                break;
            }
            tokio::select! {
                biased;
                changed = shutdown.changed() => {
                    if changed.is_err() || *shutdown.borrow() {
                        break;
                    }
                }
                accepted = listener.accept() => {
                    match accepted {
                        Ok((stream, peer_addr)) => {
                            let _ = stream.set_nodelay(true);
                            let drain_guard = drain.enter();
                            let engine = Arc::clone(&engine);
                            let metrics = Arc::clone(&metrics);
                            let rrl = Arc::clone(&rrl);
                            let obs = Arc::clone(&obs);
                            let builder = builder.clone();
                            let watcher = graceful.watcher();

                            tokio::spawn(async move {
                                let _drain_guard = drain_guard;
                                let svc = service_fn(move |req: Request<Incoming>| {
                                    let engine = Arc::clone(&engine);
                                    let metrics = Arc::clone(&metrics);
                                    let rrl = Arc::clone(&rrl);
                                    let obs = Arc::clone(&obs);
                                    async move {
                                        Ok::<_, Infallible>(handle_admin_request(
                                            &req, &engine, &metrics, &rrl, protocols, &obs,
                                        ))
                                    }
                                });
                                let conn = builder.serve_connection(TokioIo::new(stream), svc);
                                if let Err(err) = watcher.watch(conn.into_owned()).await {
                                    debug!(error = %err, %peer_addr, "admin HTTP connection closed");
                                }
                            });
                        }
                        Err(err) => {
                            if *shutdown.borrow() {
                                break;
                            }
                            warn!(error = %err, "admin HTTP accept error");
                            tokio::time::sleep(Duration::from_millis(25)).await;
                        }
                    }
                }
            }
        }

        drop(listener);
        graceful.shutdown().await;
    })
}

fn handle_admin_request(
    req: &Request<Incoming>,
    engine: &AuthoritativeEngine,
    metrics: &ServerMetrics,
    rrl: &ShardedRrlLimiter,
    protocols: HealthzProtocols,
    obs: &ObservationSessionRegistry,
) -> Response<AdminBody> {
    let path = req.uri().path();
    if let Some(session_id) = path.strip_prefix("/obs/")
        && !session_id.is_empty()
    {
        let queries = engine
            .metrics()
            .queries_total
            .load(std::sync::atomic::Ordering::Relaxed);
        let active_conns = u64::try_from(
            metrics
                .active_tcp_connections
                .load(std::sync::atomic::Ordering::Relaxed),
        )
        .unwrap_or(0);
        let fds = current_open_fds();
        let samples = [
            ("active_connections", active_conns),
            ("open_fds", fds),
            ("queries_total", queries),
        ];
        obs.observe("active_connections", active_conns);
        obs.observe("open_fds", fds);
        let result = match *req.method() {
            Method::POST => Some(obs.start_session(session_id, &samples)),
            Method::GET => obs.sample_session(session_id, &samples),
            Method::DELETE => obs.stop_session(session_id, &samples),
            _ => {
                let mut resp =
                    Response::new(Full::new(Bytes::from_static(b"method not allowed")).boxed());
                *resp.status_mut() = StatusCode::METHOD_NOT_ALLOWED;
                return resp;
            }
        };
        if let Some(snap) = result {
            if let Ok(json) = serde_json::to_vec(&snap) {
                let mut resp = Response::new(Full::new(Bytes::from(json)).boxed());
                *resp.status_mut() = StatusCode::OK;
                resp.headers_mut()
                    .insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
                return resp;
            }
        } else {
            let mut resp = Response::new(Full::new(Bytes::from_static(b"not found")).boxed());
            *resp.status_mut() = StatusCode::NOT_FOUND;
            return resp;
        }
    }

    if req.method() != Method::GET {
        let mut resp = Response::new(Full::new(Bytes::from_static(b"method not allowed")).boxed());
        *resp.status_mut() = StatusCode::METHOD_NOT_ALLOWED;
        return resp;
    }

    match req.uri().path() {
        "/metrics" => {
            let body = render_prometheus_metrics(engine, metrics, rrl);
            let mut resp = Response::new(Full::new(Bytes::from(body)).boxed());
            *resp.status_mut() = StatusCode::OK;
            resp.headers_mut().insert(
                CONTENT_TYPE,
                HeaderValue::from_static("text/plain; version=0.0.4; charset=utf-8"),
            );
            resp
        }
        "/healthz" => {
            let payload = HealthzResponse {
                status: "ok",
                revision: engine.revision().0,
                zones_count: engine.zones_count(),
                protocols,
            };
            if let Ok(json) = serde_json::to_vec(&payload) {
                let mut resp = Response::new(Full::new(Bytes::from(json)).boxed());
                *resp.status_mut() = StatusCode::OK;
                resp.headers_mut()
                    .insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
                resp
            } else {
                let mut resp =
                    Response::new(Full::new(Bytes::from_static(b"serialization failure")).boxed());
                *resp.status_mut() = StatusCode::INTERNAL_SERVER_ERROR;
                resp
            }
        }
        _ => {
            let mut resp = Response::new(Full::new(Bytes::from_static(b"not found")).boxed());
            *resp.status_mut() = StatusCode::NOT_FOUND;
            resp
        }
    }
}
