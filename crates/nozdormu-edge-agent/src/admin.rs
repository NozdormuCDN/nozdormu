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
use nozdormu_proto::ObservationSessionRegistry;
use parking_lot::Mutex;
use tokio::net::TcpListener;
use tokio::sync::watch;
use tokio::task::JoinHandle;

use crate::applier::ForwardExecutionWitness;
use crate::config::AdminServerConfig;
use crate::error::AgentError;
use crate::metrics::MetricsRegistry;

type BoxBody = http_body_util::combinators::BoxBody<Bytes, Infallible>;

/// Shared cluster sync status exposed on `GET /healthz`.
pub struct AgentStatus {
    /// Latest applied configuration revision.
    pub applied_rev: AtomicU64,
    /// Whether the outbound `WatchHub` mTLS stream is currently connected.
    pub connected: AtomicBool,
    /// Process role (`native`, `front`, `worker`).
    pub role: Mutex<String>,
    /// Current node writer lease epoch (`worker`/`front`).
    pub lease_epoch: AtomicU64,
    /// Current worker incarnation (`worker`).
    pub worker_incarnation: AtomicU64,
    /// Latest active `cache_epoch`.
    pub cache_epoch: AtomicU64,
    /// Earliest valid `cache_epoch`.
    pub earliest_valid_cache_epoch: AtomicU64,
    /// Whether cluster-wide `migration_committed` has lifted `O <-> A'` compatibility gating.
    pub migration_committed: AtomicBool,
    /// Whether an oversize snapshot/delta forced `oversize_isolated` mode.
    pub oversize_isolated: AtomicBool,
    /// Whether a retiring worker is fenced into `draining_readonly` mode.
    pub draining_readonly: AtomicBool,
    /// Whether the data plane is currently accepting business traffic cleanly.
    pub data_plane_ready: AtomicBool,
    /// Whether the initial configuration sync has completed (`true` for standalone).
    pub initial_sync_complete: AtomicBool,
    /// Whether graceful shutdown draining has started (flips `/readyz` to `503`).
    pub shutting_down: AtomicBool,
    /// Whether the WAF subsystem is currently active.
    pub feature_waf_active: AtomicBool,
    /// Whether L1 in-memory caching is currently active.
    pub feature_cache_l1_active: AtomicBool,
    /// Whether L2 `NVMe` caching is currently attached.
    pub feature_cache_l2_active: AtomicBool,
    /// Whether Origin Shield routing is currently active.
    pub feature_shield_active: AtomicBool,
    /// Whether embedded `lers-core` Auto-TLS is currently active.
    pub feature_auto_tls_active: AtomicBool,
    /// Optional sanitized JSON snapshot of `Front` handover / lease arbitrator state.
    pub handover_json: Mutex<Option<String>>,
    /// Optional live JSON provider for `GET /mesh/status`.
    pub mesh_status_fn: Mutex<Option<Arc<dyn Fn() -> String + Send + Sync>>>,
    /// Candidate forward-execution witness (`D1.4`).
    pub witness: Mutex<ForwardExecutionWitness>,
    /// Per-run read-only `observation_session_id` high-water observers (`D4`).
    pub obs: Arc<ObservationSessionRegistry>,
}

impl std::fmt::Debug for AgentStatus {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AgentStatus")
            .field("applied_rev", &self.applied_rev.load(Ordering::Relaxed))
            .field("connected", &self.connected.load(Ordering::Relaxed))
            .field("cache_epoch", &self.cache_epoch.load(Ordering::Relaxed))
            .field(
                "data_plane_ready",
                &self.data_plane_ready.load(Ordering::Relaxed),
            )
            .finish_non_exhaustive()
    }
}

impl Default for AgentStatus {
    fn default() -> Self {
        Self {
            applied_rev: AtomicU64::new(0),
            connected: AtomicBool::new(false),
            role: Mutex::new("native".to_owned()),
            lease_epoch: AtomicU64::new(0),
            worker_incarnation: AtomicU64::new(0),
            cache_epoch: AtomicU64::new(0),
            earliest_valid_cache_epoch: AtomicU64::new(0),
            migration_committed: AtomicBool::new(false),
            oversize_isolated: AtomicBool::new(false),
            draining_readonly: AtomicBool::new(false),
            data_plane_ready: AtomicBool::new(true),
            initial_sync_complete: AtomicBool::new(true),
            shutting_down: AtomicBool::new(false),
            feature_waf_active: AtomicBool::new(false),
            feature_cache_l1_active: AtomicBool::new(false),
            feature_cache_l2_active: AtomicBool::new(false),
            feature_shield_active: AtomicBool::new(false),
            feature_auto_tls_active: AtomicBool::new(false),
            handover_json: Mutex::new(None),
            mesh_status_fn: Mutex::new(None),
            witness: Mutex::new(ForwardExecutionWitness::default()),
            obs: Arc::new(ObservationSessionRegistry::new()),
        }
    }
}

impl AgentStatus {
    /// Returns `true` when the node is ready to receive new traffic from a load balancer or K8s
    /// Service.
    #[must_use]
    pub fn is_ready(&self) -> bool {
        self.data_plane_ready.load(Ordering::Acquire)
            && !self.oversize_isolated.load(Ordering::Acquire)
            && self.initial_sync_complete.load(Ordering::Acquire)
            && !self.shutting_down.load(Ordering::Acquire)
    }

    /// Returns a machine-readable reason when [`Self::is_ready`] is `false`.
    #[must_use]
    pub fn not_ready_reason(&self) -> Option<&'static str> {
        if self.shutting_down.load(Ordering::Acquire) {
            Some("shutting_down")
        } else if self.oversize_isolated.load(Ordering::Acquire) {
            Some("oversize_isolated")
        } else if !self.initial_sync_complete.load(Ordering::Acquire) {
            Some("initial_sync_pending")
        } else if !self.data_plane_ready.load(Ordering::Acquire) {
            Some("data_plane_not_ready")
        } else {
            None
        }
    }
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
    metrics.attach_obs(Arc::clone(&status.obs));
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

#[allow(clippy::too_many_lines)]
fn handle_admin_request(
    metrics: &MetricsRegistry,
    status: &AgentStatus,
    req: &Request<Incoming>,
) -> Response<BoxBody> {
    let gauges = [
        ("applied_rev", status.applied_rev.load(Ordering::Relaxed)),
        ("cache_epoch", status.cache_epoch.load(Ordering::Relaxed)),
        ("lease_epoch", status.lease_epoch.load(Ordering::Relaxed)),
        ("requests_total", metrics.total_requests()),
        (
            "active_connections",
            metrics.active_connections.load(Ordering::Relaxed),
        ),
        ("queue_depth", metrics.queue_depth.load(Ordering::Relaxed)),
        ("open_fds", nozdormu_proto::current_open_fds()),
    ];
    status.obs.observe_all(&gauges);

    let path = req.uri().path();
    if let Some(session_id) = path.strip_prefix("/obs/")
        && !session_id.is_empty()
    {
        return match *req.method() {
            Method::POST => json_response(
                StatusCode::OK,
                &status.obs.start_session(session_id, &gauges),
            ),
            Method::GET => status.obs.sample_session(session_id, &gauges).map_or_else(
                || text_response(StatusCode::NOT_FOUND, "unknown observation session"),
                |snap| json_response(StatusCode::OK, &snap),
            ),
            Method::DELETE => status.obs.stop_session(session_id, &gauges).map_or_else(
                || text_response(StatusCode::NOT_FOUND, "unknown observation session"),
                |snap| json_response(StatusCode::OK, &snap),
            ),
            _ => text_response(StatusCode::METHOD_NOT_ALLOWED, "method not allowed"),
        };
    }

    if req.method() != Method::GET {
        return text_response(StatusCode::METHOD_NOT_ALLOWED, "method not allowed");
    }

    match path {
        "/metrics" => {
            let mut body = metrics.render_prometheus();
            let witness = status.witness.lock().clone();
            let ready = u8::from(status.is_ready());
            let waf_on = u8::from(status.feature_waf_active.load(Ordering::Relaxed));
            let l1_on = u8::from(status.feature_cache_l1_active.load(Ordering::Relaxed));
            let l2_on = u8::from(status.feature_cache_l2_active.load(Ordering::Relaxed));
            let shield_on = u8::from(status.feature_shield_active.load(Ordering::Relaxed));
            let auto_tls_on = u8::from(status.feature_auto_tls_active.load(Ordering::Relaxed));
            let _ = std::fmt::Write::write_fmt(
                &mut body,
                format_args!(
                    "# TYPE nozdormu_edge_cache_epoch gauge\nnozdormu_edge_cache_epoch {}\n# TYPE nozdormu_edge_oversize_isolated gauge\nnozdormu_edge_oversize_isolated {}\n# TYPE nozdormu_edge_delta_batches_applied counter\nnozdormu_edge_delta_batches_applied {}\n# TYPE nozdormu_edge_purge_watermarks_moved_total counter\nnozdormu_edge_purge_watermarks_moved_total {}\n# TYPE nozdormu_edge_ready gauge\nnozdormu_edge_ready {ready}\n# TYPE nozdormu_edge_feature_waf_active gauge\nnozdormu_edge_feature_waf_active {waf_on}\n# TYPE nozdormu_edge_feature_cache_l1_active gauge\nnozdormu_edge_feature_cache_l1_active {l1_on}\n# TYPE nozdormu_edge_feature_cache_l2_active gauge\nnozdormu_edge_feature_cache_l2_active {l2_on}\n# TYPE nozdormu_edge_feature_shield_active gauge\nnozdormu_edge_feature_shield_active {shield_on}\n# TYPE nozdormu_edge_feature_state gauge\nnozdormu_edge_feature_state{{feature=\"waf\"}} {waf_on}\nnozdormu_edge_feature_state{{feature=\"cache_l1\"}} {l1_on}\nnozdormu_edge_feature_state{{feature=\"cache_l2_nvme\"}} {l2_on}\nnozdormu_edge_feature_state{{feature=\"origin_shield\"}} {shield_on}\nnozdormu_edge_feature_state{{feature=\"auto_tls\"}} {auto_tls_on}\n",
                    status.cache_epoch.load(Ordering::Relaxed),
                    u8::from(status.oversize_isolated.load(Ordering::Relaxed)),
                    witness.delta_batches_applied,
                    witness.purge_watermarks_moved_count,
                ),
            );
            let mut resp = Response::new(Full::new(Bytes::from(body)).boxed());
            *resp.status_mut() = StatusCode::OK;
            resp.headers_mut().insert(
                CONTENT_TYPE,
                http::HeaderValue::from_static("text/plain; version=0.0.4; charset=utf-8"),
            );
            resp
        }
        "/readyz" => {
            if let Some(reason) = status.not_ready_reason() {
                let payload = serde_json::json!({
                    "ready": false,
                    "status": "not_ready",
                    "reason": reason,
                });
                json_response(StatusCode::SERVICE_UNAVAILABLE, &payload)
            } else {
                let payload = serde_json::json!({
                    "ready": true,
                    "status": "ready",
                });
                json_response(StatusCode::OK, &payload)
            }
        }
        "/healthz" => {
            let role = status.role.lock().clone();
            let witness = status.witness.lock().clone();
            let dp_ready = status.data_plane_ready.load(Ordering::Relaxed)
                && !status.oversize_isolated.load(Ordering::Relaxed);
            let payload = serde_json::json!({
                "status": if dp_ready { "ok" } else { "isolated" },
                "ready": status.is_ready(),
                "role": role,
                "applied_rev": status.applied_rev.load(Ordering::Relaxed),
                "connected": status.connected.load(Ordering::Relaxed),
                "lease_epoch": status.lease_epoch.load(Ordering::Relaxed),
                "worker_incarnation": status.worker_incarnation.load(Ordering::Relaxed),
                "cache_epoch": status.cache_epoch.load(Ordering::Relaxed),
                "earliest_valid_cache_epoch": status.earliest_valid_cache_epoch.load(Ordering::Relaxed),
                "migration_committed": status.migration_committed.load(Ordering::Relaxed),
                "oversize_isolated": status.oversize_isolated.load(Ordering::Relaxed),
                "draining_readonly": status.draining_readonly.load(Ordering::Relaxed),
                "initial_sync_complete": status.initial_sync_complete.load(Ordering::Relaxed),
                "shutting_down": status.shutting_down.load(Ordering::Relaxed),
                "data_plane_ready": dp_ready,
                "witness": witness,
            });
            json_response(StatusCode::OK, &payload)
        }
        "/mesh/status" => {
            let provider = status.mesh_status_fn.lock().clone();
            let raw = provider.map_or_else(|| r#"{"enabled":false}"#.to_owned(), |f| f());
            let mut resp = Response::new(Full::new(Bytes::from(raw.into_bytes())).boxed());
            *resp.status_mut() = StatusCode::OK;
            resp.headers_mut().insert(
                CONTENT_TYPE,
                http::HeaderValue::from_static("application/json"),
            );
            resp
        }
        "/front/handover" => status.handover_json.lock().as_ref().map_or_else(
            || text_response(StatusCode::NOT_FOUND, "not front role"),
            |raw| {
                let mut resp =
                    Response::new(Full::new(Bytes::from(raw.as_bytes().to_vec())).boxed());
                *resp.status_mut() = StatusCode::OK;
                resp.headers_mut().insert(
                    CONTENT_TYPE,
                    http::HeaderValue::from_static("application/json"),
                );
                resp
            },
        ),
        _ => text_response(StatusCode::NOT_FOUND, "not found"),
    }
}

fn json_response<T: serde::Serialize>(status: StatusCode, value: &T) -> Response<BoxBody> {
    let json = serde_json::to_vec(value).unwrap_or_else(|_| b"{}".to_vec());
    let mut resp = Response::new(Full::new(Bytes::from(json)).boxed());
    *resp.status_mut() = status;
    resp.headers_mut().insert(
        CONTENT_TYPE,
        http::HeaderValue::from_static("application/json"),
    );
    resp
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
