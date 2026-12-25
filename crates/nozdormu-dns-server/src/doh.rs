//! Post-quantum `DNS` over `HTTPS` (`DoH`, `443` `/dns-query`, `RFC 8484`) listener.

use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use bytes::Bytes;
use http::header::{ALLOW, CACHE_CONTROL, CONTENT_LENGTH, CONTENT_TYPE};
use http::{HeaderValue, Method, Request, Response, StatusCode};
use http_body_util::combinators::BoxBody;
use http_body_util::{BodyExt as _, Full};
use hyper::body::{Body as _, Incoming};
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto;
use hyper_util::server::graceful::GracefulShutdown;
use nozdormu_dns_gslb::{AuthoritativeEngine, QueryContext};
use nozdormu_dns_wire::{MAX_TCP_FRAME_LEN, decode_message, encode_message};
use tokio::net::TcpListener;
use tokio::sync::{Semaphore, watch};
use tokio::task::JoinHandle;
use tokio_rustls::TlsAcceptor;
use tracing::{debug, warn};

use crate::drain::DrainTracker;
use crate::forward::UpstreamForwarder;
use crate::metrics::ServerMetrics;
use crate::stream::resolve_unified_async;

const DOH_PATH: &str = "/dns-query";
const DNS_MESSAGE_MIME: &str = "application/dns-message";

type DohBody = BoxBody<Bytes, Infallible>;

struct DohConnMetricGuard {
    metrics: Arc<ServerMetrics>,
}

impl DohConnMetricGuard {
    fn new(metrics: Arc<ServerMetrics>) -> Self {
        metrics
            .active_doh_connections
            .fetch_add(1, Ordering::Relaxed);
        metrics.observe_conn_change();
        Self { metrics }
    }
}

impl Drop for DohConnMetricGuard {
    fn drop(&mut self) {
        self.metrics
            .active_doh_connections
            .fetch_sub(1, Ordering::Relaxed);
        self.metrics.observe_conn_change();
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn spawn_doh_listener(
    listener: TcpListener,
    acceptor: TlsAcceptor,
    engine: Arc<AuthoritativeEngine>,
    forwarder: Option<Arc<UpstreamForwarder>>,
    metrics: Arc<ServerMetrics>,
    conn_limit: Arc<Semaphore>,
    max_body_bytes: usize,
    handshake_timeout: Duration,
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
                        Ok((tcp_stream, peer_addr)) => {
                            let Ok(permit) = Arc::clone(&conn_limit).try_acquire_owned() else {
                                debug!(%peer_addr, "DoH connection limit reached; dropping connection");
                                continue;
                            };
                            let _ = tcp_stream.set_nodelay(true);
                            let drain_guard = drain.enter();
                            let acceptor = acceptor.clone();
                            let engine = Arc::clone(&engine);
                            let forwarder = forwarder.clone();
                            let metrics = Arc::clone(&metrics);
                            let builder = builder.clone();
                            let watcher = graceful.watcher();

                            tokio::spawn(async move {
                                let _permit = permit;
                                let _drain_guard = drain_guard;
                                let _conn_metric = DohConnMetricGuard::new(Arc::clone(&metrics));

                                let tls_stream = match tokio::time::timeout(
                                    handshake_timeout,
                                    acceptor.accept(tcp_stream),
                                )
                                .await
                                {
                                    Ok(Ok(stream)) => stream,
                                    Ok(Err(err)) => {
                                        debug!(error = %err, %peer_addr, "DoH TLS handshake failed");
                                        return;
                                    }
                                    Err(_) => {
                                        debug!(%peer_addr, "DoH TLS handshake timed out");
                                        return;
                                    }
                                };

                                let svc = service_fn(move |req: Request<Incoming>| {
                                    let engine = Arc::clone(&engine);
                                    let forwarder = forwarder.clone();
                                    let metrics = Arc::clone(&metrics);
                                    async move {
                                        Ok::<_, Infallible>(
                                            handle_doh_request(
                                                req,
                                                peer_addr,
                                                &engine,
                                                forwarder.as_deref(),
                                                &metrics,
                                                max_body_bytes,
                                            )
                                            .await,
                                        )
                                    }
                                });

                                let conn = builder.serve_connection(TokioIo::new(tls_stream), svc);
                                if let Err(err) = watcher.watch(conn.into_owned()).await {
                                    debug!(error = %err, %peer_addr, "DoH connection closed");
                                }
                            });
                        }
                        Err(err) => {
                            if *shutdown.borrow() {
                                break;
                            }
                            warn!(error = %err, "DoH accept error");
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

async fn handle_doh_request(
    req: Request<Incoming>,
    peer_addr: SocketAddr,
    engine: &AuthoritativeEngine,
    forwarder: Option<&UpstreamForwarder>,
    metrics: &ServerMetrics,
    max_body_bytes: usize,
) -> Response<DohBody> {
    if req.uri().path() != DOH_PATH {
        return text_error(StatusCode::NOT_FOUND, "not found");
    }

    let wire_query = match extract_doh_wire_query(req, max_body_bytes).await {
        Ok(bytes) => bytes,
        Err(err_resp) => return err_resp,
    };

    let query = match decode_message(&wire_query) {
        Ok(msg) if !msg.header.qr => msg,
        Ok(_) => {
            metrics
                .malformed_packets_total
                .fetch_add(1, Ordering::Relaxed);
            return text_error(StatusCode::BAD_REQUEST, "expected DNS query message");
        }
        Err(_) => {
            metrics
                .malformed_packets_total
                .fetch_add(1, Ordering::Relaxed);
            return text_error(StatusCode::BAD_REQUEST, "malformed DNS wire message");
        }
    };

    metrics.doh_queries_total.fetch_add(1, Ordering::Relaxed);
    let t0 = Instant::now();
    let dns_resp =
        resolve_unified_async(engine, forwarder, &query, QueryContext::new(peer_addr.ip())).await;
    let elapsed_us = u64::try_from(t0.elapsed().as_micros()).unwrap_or(u64::MAX);
    if let Some(q) = query.questions.first() {
        metrics.record_query_outcome(
            q.qtype,
            dns_resp.header.rcode,
            dns_resp.answers.is_empty(),
            elapsed_us,
        );
    }
    metrics.observe_query_spike(engine.metrics().queries_total.load(Ordering::Relaxed));
    let min_ttl = dns_resp
        .answers
        .iter()
        .map(|rr| rr.ttl)
        .min()
        .or_else(|| dns_resp.authorities.iter().map(|rr| rr.ttl).min())
        .unwrap_or(0);

    let Ok(wire_resp) = encode_message(&dns_resp, MAX_TCP_FRAME_LEN) else {
        return text_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "failed to encode DNS response",
        );
    };

    let mut resp = Response::new(Full::new(Bytes::from(wire_resp)).boxed());
    *resp.status_mut() = StatusCode::OK;
    resp.headers_mut()
        .insert(CONTENT_TYPE, HeaderValue::from_static(DNS_MESSAGE_MIME));
    if let Ok(cache_val) = HeaderValue::from_str(&format!("max-age={min_ttl}")) {
        resp.headers_mut().insert(CACHE_CONTROL, cache_val);
    }
    resp
}

async fn extract_doh_wire_query(
    req: Request<Incoming>,
    max_body_bytes: usize,
) -> Result<Vec<u8>, Response<DohBody>> {
    match *req.method() {
        Method::POST => {
            let valid_ct = req
                .headers()
                .get(CONTENT_TYPE)
                .and_then(|v| v.to_str().ok())
                .and_then(|v| v.split(';').next())
                .is_some_and(|mime| mime.trim().eq_ignore_ascii_case(DNS_MESSAGE_MIME));
            if !valid_ct {
                return Err(text_error(
                    StatusCode::UNSUPPORTED_MEDIA_TYPE,
                    "Content-Type must be application/dns-message",
                ));
            }
            if let Some(len_hdr) = req.headers().get(CONTENT_LENGTH)
                && let Ok(len_str) = len_hdr.to_str()
                && let Ok(declared_len) = len_str.trim().parse::<usize>()
                && declared_len > max_body_bytes
            {
                return Err(text_error(
                    StatusCode::PAYLOAD_TOO_LARGE,
                    "DNS query exceeds 64 KiB limit",
                ));
            }
            read_bounded_body(req.into_body(), max_body_bytes)
                .await
                .map_err(|status| {
                    let msg = if status == StatusCode::PAYLOAD_TOO_LARGE {
                        "DNS query exceeds 64 KiB limit"
                    } else {
                        "failed to read request body"
                    };
                    text_error(status, msg)
                })
        }
        Method::GET => {
            let Some(dns_param) = extract_dns_query_param(req.uri().query()) else {
                return Err(text_error(
                    StatusCode::BAD_REQUEST,
                    "missing `dns` query parameter",
                ));
            };
            if dns_param.is_empty() {
                return Err(text_error(
                    StatusCode::BAD_REQUEST,
                    "empty `dns` query parameter",
                ));
            }
            let max_b64_len = max_body_bytes.div_ceil(3).saturating_mul(4);
            if dns_param.len() > max_b64_len {
                return Err(text_error(
                    StatusCode::PAYLOAD_TOO_LARGE,
                    "DNS query exceeds 64 KiB limit",
                ));
            }
            let Ok(decoded) = URL_SAFE_NO_PAD.decode(dns_param.as_bytes()) else {
                return Err(text_error(
                    StatusCode::BAD_REQUEST,
                    "invalid base64url `dns` query parameter",
                ));
            };
            if decoded.len() > max_body_bytes {
                return Err(text_error(
                    StatusCode::PAYLOAD_TOO_LARGE,
                    "DNS query exceeds 64 KiB limit",
                ));
            }
            Ok(decoded)
        }
        _ => {
            let mut resp = text_error(StatusCode::METHOD_NOT_ALLOWED, "method not allowed");
            resp.headers_mut()
                .insert(ALLOW, HeaderValue::from_static("GET, POST"));
            Err(resp)
        }
    }
}

fn extract_dns_query_param(query: Option<&str>) -> Option<&str> {
    let query = query?;
    for pair in query.split('&') {
        if let Some((k, v)) = pair.split_once('=')
            && k == "dns"
        {
            return Some(v);
        }
    }
    None
}

async fn read_bounded_body(mut body: Incoming, max_bytes: usize) -> Result<Vec<u8>, StatusCode> {
    let hint = usize::try_from(body.size_hint().lower()).unwrap_or(0);
    let mut out = Vec::with_capacity(hint.min(max_bytes).min(4096));
    while let Some(frame) = body.frame().await {
        let frame = frame.map_err(|_| StatusCode::BAD_REQUEST)?;
        if let Ok(data) = frame.into_data() {
            if out.len().saturating_add(data.len()) > max_bytes {
                return Err(StatusCode::PAYLOAD_TOO_LARGE);
            }
            out.extend_from_slice(&data);
        }
    }
    Ok(out)
}

fn text_error(status: StatusCode, msg: &'static str) -> Response<DohBody> {
    let mut resp = Response::new(Full::new(Bytes::from_static(msg.as_bytes())).boxed());
    *resp.status_mut() = status;
    resp.headers_mut().insert(
        CONTENT_TYPE,
        HeaderValue::from_static("text/plain; charset=utf-8"),
    );
    resp
}
