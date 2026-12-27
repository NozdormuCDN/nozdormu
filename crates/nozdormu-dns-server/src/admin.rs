//! Admin `HTTP` endpoint serving `Prometheus` `/metrics` and `JSON` `/healthz`.

use std::convert::Infallible;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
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
use nozdormu_proto::current_open_fds;
use serde::Serialize;
use tokio::net::TcpListener;
use tokio::sync::watch;
use tokio::task::JoinHandle;
use tracing::{debug, warn};

use crate::diag::{DiagnosticEvent, DiagnosticTracker, K8sMetricsProvider};
use crate::drain::DrainTracker;
use crate::forward::UpstreamForwarder;
use crate::metrics::{ServerMetrics, render_prometheus_metrics_full};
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

#[derive(Debug, Serialize)]
struct RecentErrorsResponse {
    count: usize,
    suppressed_logs_total: u64,
    slow_query_threshold_ms: u64,
    events: Vec<DiagnosticEvent>,
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn spawn_admin_listener(
    listener: TcpListener,
    engine: Arc<AuthoritativeEngine>,
    metrics: Arc<ServerMetrics>,
    rrl: Arc<ShardedRrlLimiter>,
    forwarder: Option<Arc<UpstreamForwarder>>,
    diagnostics: Arc<DiagnosticTracker>,
    k8s_metrics_provider: Option<K8sMetricsProvider>,
    readiness_gate: Option<Arc<AtomicBool>>,
    protocols: HealthzProtocols,
    drain: Arc<DrainTracker>,
    mut shutdown: watch::Receiver<bool>,
) -> JoinHandle<()> {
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
                            let forwarder = forwarder.clone();
                            let diagnostics = Arc::clone(&diagnostics);
                            let k8s_metrics_provider = k8s_metrics_provider.clone();
                            let readiness_gate = readiness_gate.clone();
                            let builder = builder.clone();
                            let watcher = graceful.watcher();
                            let drain_ref = Arc::clone(&drain);

                            tokio::spawn(async move {
                                let _drain_guard = drain_guard;
                                let svc = service_fn(move |req: Request<Incoming>| {
                                    let engine = Arc::clone(&engine);
                                    let metrics = Arc::clone(&metrics);
                                    let rrl = Arc::clone(&rrl);
                                    let forwarder = forwarder.clone();
                                    let diagnostics = Arc::clone(&diagnostics);
                                    let k8s_metrics_provider = k8s_metrics_provider.clone();
                                    let readiness_gate = readiness_gate.clone();
                                    let drain_ref = Arc::clone(&drain_ref);
                                    async move {
                                        Ok::<_, Infallible>(handle_admin_request(
                                            &req,
                                            &engine,
                                            &metrics,
                                            &rrl,
                                            forwarder.as_deref(),
                                            &diagnostics,
                                            k8s_metrics_provider.as_deref(),
                                            readiness_gate.as_deref(),
                                            drain_ref.is_draining(),
                                            protocols,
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

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
fn handle_admin_request(
    req: &Request<Incoming>,
    engine: &AuthoritativeEngine,
    metrics: &ServerMetrics,
    rrl: &ShardedRrlLimiter,
    forwarder: Option<&UpstreamForwarder>,
    diagnostics: &DiagnosticTracker,
    k8s_metrics_provider: Option<&(dyn Fn() -> crate::diag::K8sMetricsView + Send + Sync)>,
    readiness_gate: Option<&AtomicBool>,
    is_draining: bool,
    protocols: HealthzProtocols,
) -> Response<AdminBody> {
    let path = req.uri().path();
    if let Some(session_id) = path.strip_prefix("/obs/")
        && !session_id.is_empty()
    {
        let obs = metrics.obs_registry();
        let queries = engine
            .metrics()
            .queries_total
            .load(std::sync::atomic::Ordering::Relaxed);
        let active_conns = metrics.total_active_connections();
        let fds = current_open_fds();
        let samples = [
            ("active_connections", active_conns),
            ("open_fds", fds),
            ("queries_total", queries),
        ];
        obs.observe_all(&samples);
        let result = match *req.method() {
            Method::POST => {
                let existed = obs.sample_session(session_id, &samples).is_some();
                let snap = obs.start_session(session_id, &samples);
                if !existed {
                    metrics.active_obs_sessions.fetch_add(1, Ordering::AcqRel);
                }
                Some(snap)
            }
            Method::GET => obs.sample_session(session_id, &samples),
            Method::DELETE => {
                let stopped = obs.stop_session(session_id, &samples);
                if stopped.is_some() {
                    metrics.active_obs_sessions.fetch_sub(1, Ordering::AcqRel);
                }
                stopped
            }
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
            let fwd_snap = forwarder.map(UpstreamForwarder::metrics_snapshot);
            let k8s_view = k8s_metrics_provider.map(|f| f());
            let body = render_prometheus_metrics_full(
                engine,
                metrics,
                rrl,
                fwd_snap.as_ref(),
                Some(diagnostics),
                k8s_view.as_ref(),
            );
            let mut resp = Response::new(Full::new(Bytes::from(body)).boxed());
            *resp.status_mut() = StatusCode::OK;
            resp.headers_mut().insert(
                CONTENT_TYPE,
                HeaderValue::from_static("text/plain; version=0.0.4; charset=utf-8"),
            );
            resp
        }
        "/debug/recent-errors" => {
            let events = diagnostics.recent_events();
            let payload = RecentErrorsResponse {
                count: events.len(),
                suppressed_logs_total: diagnostics.suppressed_logs_total.load(Ordering::Relaxed),
                slow_query_threshold_ms: diagnostics.slow_threshold_us() / 1000,
                events,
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
        "/readyz" => {
            let gate_ok = readiness_gate.is_none_or(|g| g.load(Ordering::Acquire));
            if !is_draining && gate_ok {
                let mut resp = Response::new(Full::new(Bytes::from_static(b"ok\n")).boxed());
                *resp.status_mut() = StatusCode::OK;
                resp
            } else {
                let mut resp = Response::new(Full::new(Bytes::from_static(b"not ready\n")).boxed());
                *resp.status_mut() = StatusCode::SERVICE_UNAVAILABLE;
                resp
            }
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
