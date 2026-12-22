//! 5-phase WAF orchestration helpers bridging [`ProxyPipeline`](crate::ProxyPipeline) and
//! `nozdormu-edge-waf`.

use std::pin::Pin;
use std::task::{Context, Poll};

use bytes::Bytes;
use http::header::{CONTENT_TYPE, LOCATION};
use http::{HeaderValue, Method, Request, Response, StatusCode};
use http_body_util::BodyExt as _;
use hyper::body::{Body, Frame};
use nozdormu_edge_upstream::{BoxBody, UpstreamError, empty_body, full_body};
use nozdormu_edge_waf::{WafInterruption, WafInterruptionAction};

use crate::hooks::PipelineContext;

/// Returns `true` when Phase 2 must asynchronously buffer and inspect the request body.
#[inline]
pub(crate) fn should_read_waf_request_body(
    ctx: &PipelineContext<'_>,
    req: &Request<BoxBody>,
) -> bool {
    ctx.waf_tx.as_ref().is_some_and(|waf_tx| {
        waf_tx.is_request_body_accessible()
            && *req.method() != Method::GET
            && *req.method() != Method::HEAD
            && !req.body().is_end_stream()
    })
}

/// Synchronous zero-allocation WAF Phase 2 fast path when no request body needs buffering.
#[inline]
pub(crate) fn run_waf_phase2_no_body(ctx: &mut PipelineContext<'_>) -> Option<Response<BoxBody>> {
    let waf_tx = ctx.waf_tx.as_mut()?;
    match waf_tx.process_request_body() {
        Ok(Some(intr)) => Some(waf_interruption_response(&intr)),
        Ok(None) => None,
        Err(_) => Some(waf_error_response(
            StatusCode::BAD_REQUEST,
            "request phase 2 inspection failed",
        )),
    }
}

/// Executes WAF Phase 2 on `req` before forwarding to origin.
///
/// When `SecRequestBodyAccess` is enabled and the request carries a body, streams chunks into
/// `tx.write_request_body` up to `request_body_limit` while preserving refcounted `Bytes` frames
/// (and chaining any unbuffered tail if `ProcessPartial` exceeded the limit).
pub(crate) async fn run_waf_phase2(
    ctx: &mut PipelineContext<'_>,
    req: &mut Request<BoxBody>,
) -> Option<Response<BoxBody>> {
    if !should_read_waf_request_body(ctx, req) {
        return run_waf_phase2_no_body(ctx);
    }
    let waf_tx = ctx.waf_tx.as_mut()?;
    let limit = waf_tx.request_body_limit();
    let mut body = std::mem::replace(req.body_mut(), empty_body());
    let mut frames: Vec<Bytes> = Vec::new();
    let mut total_bytes = 0usize;
    let mut hit_limit = false;

    while let Some(frame_res) = body.frame().await {
        match frame_res {
            Ok(frame) => {
                if let Some(data) = frame.into_data().ok().filter(|d| !d.is_empty()) {
                    total_bytes = total_bytes.saturating_add(data.len());
                    frames.push(data);
                    if total_bytes > limit {
                        hit_limit = true;
                        break;
                    }
                }
            }
            Err(_) => {
                return Some(waf_error_response(
                    StatusCode::BAD_REQUEST,
                    "request body stream error",
                ));
            }
        }
    }

    match waf_tx.process_request_body_chunks(&frames) {
        Ok(Some(intr)) => return Some(waf_interruption_response(&intr)),
        Ok(None) => {}
        Err(_) => {
            return Some(waf_error_response(
                StatusCode::BAD_REQUEST,
                "request body inspection failed",
            ));
        }
    }

    *req.body_mut() = if hit_limit && !body.is_end_stream() {
        chain_frames_and_tail(frames, body)
    } else {
        frames_to_body(frames)
    };

    None
}

/// Outcome of synchronous WAF Phase 3 + Phase 4 evaluation.
pub(crate) enum Phase34SyncOutcome {
    AllowDone,
    Blocked(Response<BoxBody>),
    NeedAsyncBody,
}

/// Evaluates WAF Phase 3 (and Phase 4 synchronously when the response body is absent or not
/// processable), avoiding `Box::pin` heap allocation on non-inspected responses.
#[inline]
pub(crate) fn try_run_waf_phase3_and_4_sync(
    ctx: &mut PipelineContext<'_>,
    resp: &Response<BoxBody>,
) -> Phase34SyncOutcome {
    let Some(waf_tx) = ctx.waf_tx.as_mut() else {
        return Phase34SyncOutcome::AllowDone;
    };
    if let Some(intr) = waf_tx.eval_phase3(resp.status(), resp.version(), resp.headers()) {
        return Phase34SyncOutcome::Blocked(waf_interruption_response(&intr));
    }
    if !waf_tx.is_response_body_processable() || resp.body().is_end_stream() {
        return match waf_tx.process_response_body() {
            Ok(Some(intr)) => Phase34SyncOutcome::Blocked(waf_interruption_response(&intr)),
            Ok(None) => Phase34SyncOutcome::AllowDone,
            Err(_) => Phase34SyncOutcome::Blocked(waf_error_response(
                StatusCode::BAD_GATEWAY,
                "response phase 4 inspection failed",
            )),
        };
    }
    Phase34SyncOutcome::NeedAsyncBody
}

/// Executes WAF Phase 3 (response headers) ONLY.
#[allow(dead_code)]
pub(crate) fn run_waf_phase3(
    ctx: &mut PipelineContext<'_>,
    resp: &Response<BoxBody>,
) -> Option<Response<BoxBody>> {
    let waf_tx = ctx.waf_tx.as_mut()?;
    waf_tx
        .eval_phase3(resp.status(), resp.version(), resp.headers())
        .map(|intr| waf_interruption_response(&intr))
}

/// Executes WAF Phase 4 (response body) ONLY if `is_response_body_processable()` is `true`;
/// otherwise runs header-only Phase 4 rules and leaves `resp.body()` untouched for zero-copy
/// streaming!
pub(crate) async fn run_waf_phase4(
    ctx: &mut PipelineContext<'_>,
    resp: &mut Response<BoxBody>,
) -> Option<Response<BoxBody>> {
    let waf_tx = ctx.waf_tx.as_mut()?;
    if !waf_tx.is_response_body_processable() {
        return match waf_tx.process_response_body() {
            Ok(Some(intr)) => Some(waf_interruption_response(&intr)),
            Ok(None) => None,
            Err(_) => Some(waf_error_response(
                StatusCode::BAD_GATEWAY,
                "response phase 4 inspection failed",
            )),
        };
    }

    let limit = waf_tx.response_body_limit();
    let mut body = std::mem::replace(resp.body_mut(), empty_body());
    let mut frames: Vec<Bytes> = Vec::new();
    let mut total_fed = 0usize;
    let mut hit_limit = false;

    while let Some(frame_res) = body.frame().await {
        match frame_res {
            Ok(frame) => {
                if let Some(data) = frame.into_data().ok().filter(|d| !d.is_empty()) {
                    frames.push(data.clone());
                    match waf_tx.write_response_body(&data) {
                        Ok((Some(intr), _)) => return Some(waf_interruption_response(&intr)),
                        Ok((None, written)) => {
                            total_fed = total_fed.saturating_add(written);
                            if written < data.len() || total_fed >= limit {
                                hit_limit = true;
                                break;
                            }
                        }
                        Err(_) => {
                            return Some(waf_error_response(
                                StatusCode::BAD_GATEWAY,
                                "response body WAF error",
                            ));
                        }
                    }
                }
            }
            Err(_) => {
                return Some(waf_error_response(
                    StatusCode::BAD_GATEWAY,
                    "upstream response body stream error",
                ));
            }
        }
    }

    match waf_tx.process_response_body() {
        Ok(Some(intr)) => return Some(waf_interruption_response(&intr)),
        Ok(None) => {}
        Err(_) => {
            return Some(waf_error_response(
                StatusCode::BAD_GATEWAY,
                "response body WAF evaluation failed",
            ));
        }
    }

    *resp.body_mut() = if hit_limit && !body.is_end_stream() {
        chain_frames_and_tail(frames, body)
    } else {
        frames_to_body(frames)
    };
    None
}

/// Executes WAF Phase 3 and Phase 4 sequentially on an upstream response.
pub(crate) async fn run_waf_phase3_and_4(
    ctx: &mut PipelineContext<'_>,
    resp: &mut Response<BoxBody>,
) -> Option<Response<BoxBody>> {
    if let Some(blocked) = run_waf_phase3(ctx, resp) {
        return Some(blocked);
    }
    run_waf_phase4(ctx, resp).await
}

/// Executes WAF Phase 5 OCSF logging if a [`WafTransaction`] is active on `ctx`.
pub(crate) fn finish_waf_phase5(ctx: &mut PipelineContext<'_>) {
    if let Some(waf_tx) = ctx.waf_tx.as_mut() {
        waf_tx.finish_logging();
    }
}

pub(crate) fn waf_interruption_response(intr: &WafInterruption) -> Response<BoxBody> {
    if intr.action == WafInterruptionAction::Redirect && !intr.data.is_empty() {
        let status = StatusCode::from_u16(intr.status)
            .ok()
            .filter(StatusCode::is_redirection)
            .unwrap_or(StatusCode::FOUND);
        let mut builder = Response::builder().status(status);
        if let Ok(loc) = HeaderValue::from_str(&intr.data) {
            builder = builder.header(LOCATION, loc);
        }
        return builder
            .body(empty_body())
            .unwrap_or_else(|_| Response::new(empty_body()));
    }

    let status = StatusCode::from_u16(intr.status)
        .ok()
        .filter(|s| s.as_u16() >= 400)
        .unwrap_or(StatusCode::FORBIDDEN);
    Response::builder()
        .status(status)
        .header(CONTENT_TYPE, "text/plain; charset=utf-8")
        .body(full_body(format!("blocked by WAF (rule {})", intr.rule_id)))
        .unwrap_or_else(|_| Response::new(empty_body()))
}

fn waf_error_response(status: StatusCode, msg: &str) -> Response<BoxBody> {
    Response::builder()
        .status(status)
        .header(CONTENT_TYPE, "text/plain; charset=utf-8")
        .body(full_body(msg.to_owned()))
        .unwrap_or_else(|_| Response::new(empty_body()))
}

fn frames_to_body(mut frames: Vec<Bytes>) -> BoxBody {
    if frames.is_empty() {
        return empty_body();
    }
    if frames.len() == 1 {
        return full_body(frames.pop().unwrap_or_default());
    }
    BoxBody::frames(frames.into())
}

fn chain_frames_and_tail(prefix: Vec<Bytes>, tail: BoxBody) -> BoxBody {
    BoxBody::boxed(ChainedFramesBody {
        prefix: prefix.into(),
        tail,
    })
}

struct ChainedFramesBody {
    prefix: std::collections::VecDeque<Bytes>,
    tail: BoxBody,
}

impl Body for ChainedFramesBody {
    type Data = Bytes;
    type Error = UpstreamError;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        if let Some(next) = self.prefix.pop_front() {
            return Poll::Ready(Some(Ok(Frame::data(next))));
        }
        Pin::new(&mut self.tail).poll_frame(cx)
    }
}
