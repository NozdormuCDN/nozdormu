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

/// Executes WAF Phase 2 on `req` before forwarding to origin.
///
/// When `SecRequestBodyAccess` is enabled and the request carries a body, streams chunks into
/// `tx.write_request_body` up to `request_body_limit` while preserving refcounted `Bytes` frames
/// (and chaining any unbuffered tail if `ProcessPartial` exceeded the limit).
pub(crate) async fn run_waf_phase2(
    ctx: &mut PipelineContext<'_>,
    req: &mut Request<BoxBody>,
) -> Option<Response<BoxBody>> {
    let waf_tx = ctx.waf_tx.as_mut()?;

    let should_read_body = waf_tx.is_request_body_accessible()
        && *req.method() != Method::GET
        && *req.method() != Method::HEAD
        && !req.body().is_end_stream();

    if should_read_body {
        let limit = waf_tx.request_body_limit();
        let size_hint = req
            .body()
            .size_hint()
            .exact()
            .or_else(|| {
                req.headers()
                    .get(http::header::CONTENT_LENGTH)
                    .and_then(|v| v.to_str().ok())
                    .and_then(|s| s.trim().parse::<u64>().ok())
            })
            .unwrap_or_else(|| req.body().size_hint().lower());
        if size_hint > 0 {
            waf_tx.reserve_request_body(usize::try_from(size_hint).unwrap_or(limit));
        }
        let mut body = std::mem::replace(req.body_mut(), empty_body());
        let mut frames: Vec<Bytes> = Vec::new();
        let mut total_fed = 0usize;
        let mut hit_limit = false;

        while let Some(frame_res) = body.frame().await {
            match frame_res {
                Ok(frame) => {
                    if let Some(data) = frame.into_data().ok().filter(|d| !d.is_empty()) {
                        frames.push(data.clone());
                        match waf_tx.write_request_body(&data) {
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
                                    StatusCode::BAD_REQUEST,
                                    "malformed request body",
                                ));
                            }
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

        match waf_tx.process_request_body() {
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
    } else {
        match waf_tx.process_request_body() {
            Ok(Some(intr)) => return Some(waf_interruption_response(&intr)),
            Ok(None) => {}
            Err(_) => {
                return Some(waf_error_response(
                    StatusCode::BAD_REQUEST,
                    "request phase 2 inspection failed",
                ));
            }
        }
    }

    None
}

/// Executes WAF Phase 3 (response headers) ONLY.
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
