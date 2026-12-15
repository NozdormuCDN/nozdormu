//! QUIC/HTTP/3 endpoint binding, stream adaptation into [`ProxyPipeline`], and graceful drain.

use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use bytes::{Buf as _, Bytes};
use h3::error::Code;
use h3::server::RequestResolver;
use http::Request;
use http::header::{CONNECTION, HeaderMap, HeaderName, TRANSFER_ENCODING, UPGRADE};
use http_body_util::BodyExt as _;
use hyper::body::{Body, Frame};
use nozdormu_edge_proxy::{ConnContext, IngressProtocol, ProxyPipeline, ServerDrainConfig};
use nozdormu_edge_tls::TlsIngressState;
use nozdormu_edge_upstream::{BoxBody, UpstreamError};
use parking_lot::Mutex;
use tokio::sync::{Notify, watch};

use crate::error::H3Error;
use crate::tls::build_quic_server_config_with_pqc;

const KEEP_ALIVE_HEADER: HeaderName = HeaderName::from_static("keep-alive");
const PROXY_CONNECTION_HEADER: HeaderName = HeaderName::from_static("proxy-connection");

/// Binds a `quinn::Endpoint` over a pre-configured non-blocking UDP socket using `tls_state`
/// with PQC-prioritized key exchange (`pqc_strict = false`).
///
/// # Errors
///
/// Returns [`H3Error`] if socket inspection, QUIC TLS configuration, or endpoint creation fails.
pub fn bind_h3_endpoint(
    socket: std::net::UdpSocket,
    tls_state: &TlsIngressState,
) -> Result<quinn::Endpoint, H3Error> {
    bind_h3_endpoint_with_pqc(socket, tls_state, false)
}

/// Binds a `quinn::Endpoint` over a pre-configured non-blocking UDP socket using `tls_state`
/// and an explicit `pqc_strict` policy.
///
/// # Errors
///
/// Returns [`H3Error`] if socket inspection, QUIC TLS configuration, or endpoint creation fails.
pub fn bind_h3_endpoint_with_pqc(
    socket: std::net::UdpSocket,
    tls_state: &TlsIngressState,
    pqc_strict: bool,
) -> Result<quinn::Endpoint, H3Error> {
    let local_ip = socket.local_addr().ok().map(|addr| addr.ip());
    let server_config = build_quic_server_config_with_pqc(tls_state, local_ip, pqc_strict)?;
    let endpoint = quinn::Endpoint::new(
        quinn::EndpointConfig::default(),
        Some(server_config),
        socket,
        Arc::new(quinn::TokioRuntime),
    )?;
    Ok(endpoint)
}

/// Serves HTTP/3 traffic on `endpoint` into `pipeline` until `shutdown` becomes `true`, then
/// initiates graceful GOAWAY + request drain and `endpoint.wait_idle()` within `drain.drain_timeout`.
pub async fn serve_h3_endpoint(
    endpoint: quinn::Endpoint,
    pipeline: Arc<ProxyPipeline>,
    mut shutdown: watch::Receiver<bool>,
    drain: ServerDrainConfig,
) {
    let local_addr = endpoint
        .local_addr()
        .unwrap_or_else(|_| SocketAddr::from(([0, 0, 0, 0], 0)));
    let active_requests = Arc::new(AtomicUsize::new(0));
    let drain_notify = Arc::new(Notify::new());

    loop {
        if *shutdown.borrow() {
            break;
        }
        tokio::select! {
            incoming_opt = endpoint.accept() => {
                let Some(incoming) = incoming_opt else {
                    break;
                };
                let pipeline = Arc::clone(&pipeline);
                let shutdown_rx = shutdown.clone();
                let active_requests = Arc::clone(&active_requests);
                let drain_notify = Arc::clone(&drain_notify);
                tokio::spawn(async move {
                    serve_quic_connection(
                        incoming,
                        local_addr,
                        pipeline,
                        shutdown_rx,
                        active_requests,
                        drain_notify,
                    )
                    .await;
                });
            }
            changed = shutdown.changed() => {
                if changed.is_err() || *shutdown.borrow() {
                    break;
                }
            }
        }
    }

    // Refuse any new QUIC handshakes while draining in-flight HTTP/3 requests.
    endpoint.set_server_config(None);

    let drain_start = Instant::now();
    wait_for_active_requests(&active_requests, &drain_notify, drain.drain_timeout).await;

    endpoint.close(quinn::VarInt::from_u32(0), b"graceful shutdown");
    let remaining = drain
        .drain_timeout
        .saturating_sub(drain_start.elapsed())
        .max(Duration::from_millis(250));
    if tokio::time::timeout(remaining, endpoint.wait_idle())
        .await
        .is_err()
    {
        tracing::warn!(
            timeout_secs = drain.drain_timeout.as_secs_f64(),
            "HTTP/3 endpoint idle drain timed out"
        );
    } else {
        tracing::info!("HTTP/3 endpoint drained cleanly");
    }
}

async fn wait_for_active_requests(
    active_requests: &AtomicUsize,
    drain_notify: &Notify,
    timeout: Duration,
) {
    let deadline = tokio::time::sleep(timeout);
    tokio::pin!(deadline);

    loop {
        let notified = drain_notify.notified();
        if active_requests.load(Ordering::Acquire) == 0 {
            return;
        }
        tokio::select! {
            () = notified => {}
            () = &mut deadline => {
                tracing::warn!(
                    remaining_requests = active_requests.load(Ordering::Acquire),
                    "HTTP/3 in-flight request drain timed out"
                );
                return;
            }
        }
    }
}

async fn serve_quic_connection(
    incoming: quinn::Incoming,
    local_addr: SocketAddr,
    pipeline: Arc<ProxyPipeline>,
    mut shutdown: watch::Receiver<bool>,
    active_requests: Arc<AtomicUsize>,
    drain_notify: Arc<Notify>,
) {
    let _conn_guard = ConnGuard::new(Arc::clone(&pipeline));
    let conn = match incoming.await {
        Ok(conn) => conn,
        Err(err) => {
            tracing::debug!(error = %err, "QUIC handshake failed");
            return;
        }
    };

    let client_addr = conn.remote_address();
    let tls_sni = conn
        .handshake_data()
        .and_then(|any| any.downcast::<quinn::crypto::rustls::HandshakeData>().ok())
        .and_then(|hs| hs.server_name);

    let conn_ctx = ConnContext {
        client_addr,
        local_addr,
        is_tls: true,
        tls_sni,
        protocol: IngressProtocol::Http3,
    };

    let mut h3_conn = match h3::server::Connection::new(h3_quinn::Connection::new(conn)).await {
        Ok(conn) => conn,
        Err(err) => {
            tracing::debug!(error = %err, %client_addr, "HTTP/3 connection setup failed");
            return;
        }
    };

    let mut goaway_sent = *shutdown.borrow();
    if goaway_sent && let Err(err) = h3_conn.shutdown(0).await {
        tracing::debug!(error = %err, %client_addr, "HTTP/3 initial GOAWAY failed");
        return;
    }

    loop {
        tokio::select! {
            biased;
            changed = shutdown.changed(), if !goaway_sent => {
                if changed.is_err() || *shutdown.borrow() {
                    goaway_sent = true;
                    if let Err(err) = h3_conn.shutdown(0).await {
                        tracing::debug!(error = %err, %client_addr, "HTTP/3 GOAWAY failed");
                        break;
                    }
                }
            }
            accepted = h3_conn.accept() => {
                match accepted {
                    Ok(Some(resolver)) => {
                        let pipeline = Arc::clone(&pipeline);
                        let conn_ctx = conn_ctx.clone();
                        let active_requests = Arc::clone(&active_requests);
                        let drain_notify = Arc::clone(&drain_notify);
                        active_requests.fetch_add(1, Ordering::AcqRel);
                        tokio::spawn(async move {
                            let _req_guard = RequestGuard::new(active_requests, drain_notify);
                            handle_h3_request(resolver, pipeline, conn_ctx).await;
                        });
                    }
                    Ok(None) => break,
                    Err(err) => {
                        tracing::debug!(error = %err, %client_addr, "HTTP/3 connection ended");
                        break;
                    }
                }
            }
        }
    }
}

async fn handle_h3_request(
    resolver: RequestResolver<h3_quinn::Connection, Bytes>,
    pipeline: Arc<ProxyPipeline>,
    conn_ctx: ConnContext,
) {
    let (req_head, req_stream) = match resolver.resolve_request().await {
        Ok(pair) => pair,
        Err(err) => {
            tracing::debug!(error = %err, "failed to resolve HTTP/3 request headers");
            return;
        }
    };

    let (mut send_stream, recv_stream) = req_stream.split();
    let (parts, ()) = req_head.into_parts();
    let body: BoxBody = H3RecvBody::new(recv_stream).boxed();
    let req = Request::from_parts(parts, body);

    let resp = pipeline.handle(req, &conn_ctx).await;
    let (mut resp_parts, mut resp_body) = resp.into_parts();
    strip_h3_forbidden_headers(&mut resp_parts.headers);

    let mut head = http::Response::new(());
    *head.status_mut() = resp_parts.status;
    *head.headers_mut() = resp_parts.headers;

    if let Err(err) = send_stream.send_response(head).await {
        tracing::debug!(error = %err, "failed to send HTTP/3 response headers");
        return;
    }

    while let Some(frame_res) = resp_body.frame().await {
        match frame_res {
            Ok(frame) => {
                if let Ok(data) = frame.into_data()
                    && !data.is_empty()
                    && let Err(err) = send_stream.send_data(data).await
                {
                    tracing::debug!(error = %err, "failed to send HTTP/3 response chunk");
                    return;
                }
            }
            Err(err) => {
                tracing::debug!(error = %err, "upstream/pipeline body error on HTTP/3 stream");
                send_stream.stop_stream(Code::H3_INTERNAL_ERROR);
                return;
            }
        }
    }

    if let Err(err) = send_stream.finish().await {
        tracing::debug!(error = %err, "failed to finish HTTP/3 response stream");
    }
}

fn strip_h3_forbidden_headers(headers: &mut HeaderMap) {
    headers.remove(CONNECTION);
    headers.remove(KEEP_ALIVE_HEADER);
    headers.remove(PROXY_CONNECTION_HEADER);
    headers.remove(TRANSFER_ENCODING);
    headers.remove(UPGRADE);
}

struct H3RecvBody {
    stream: Mutex<h3::server::RequestStream<h3_quinn::RecvStream, Bytes>>,
    ended: bool,
}

impl H3RecvBody {
    fn new(stream: h3::server::RequestStream<h3_quinn::RecvStream, Bytes>) -> Self {
        Self {
            stream: Mutex::new(stream),
            ended: false,
        }
    }
}

impl Body for H3RecvBody {
    type Data = Bytes;
    type Error = UpstreamError;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        let this = self.get_mut();
        if this.ended {
            return Poll::Ready(None);
        }

        let stream = this.stream.get_mut();
        loop {
            match stream.poll_recv_data(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Ok(Some(mut buf))) => {
                    let remaining = buf.remaining();
                    if remaining == 0 {
                        continue;
                    }
                    let bytes = buf.copy_to_bytes(remaining);
                    return Poll::Ready(Some(Ok(Frame::data(bytes))));
                }
                Poll::Ready(Ok(None)) => {
                    this.ended = true;
                    return Poll::Ready(None);
                }
                Poll::Ready(Err(err)) => {
                    this.ended = true;
                    return Poll::Ready(Some(Err(UpstreamError::Connect(std::io::Error::other(
                        err.to_string(),
                    )))));
                }
            }
        }
    }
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

struct RequestGuard {
    active_requests: Arc<AtomicUsize>,
    drain_notify: Arc<Notify>,
}

impl RequestGuard {
    fn new(active_requests: Arc<AtomicUsize>, drain_notify: Arc<Notify>) -> Self {
        Self {
            active_requests,
            drain_notify,
        }
    }
}

impl Drop for RequestGuard {
    fn drop(&mut self) {
        if self.active_requests.fetch_sub(1, Ordering::AcqRel) == 1 {
            self.drain_notify.notify_waiters();
        }
    }
}
