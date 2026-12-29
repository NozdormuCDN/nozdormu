//! 5-phase WAF orchestration helpers bridging [`ProxyPipeline`](crate::ProxyPipeline) and the
//! pluggable [`crate::waf`] SPI.

use std::pin::Pin;
use std::task::{Context, Poll};

use crate::waf::{WafInterruption, WafInterruptionAction};
use bytes::Bytes;
use http::header::{CONTENT_LENGTH, CONTENT_TYPE, LOCATION, TRANSFER_ENCODING};
use http::{HeaderValue, Request, Response, StatusCode};
use http_body_util::BodyExt as _;
use hyper::body::{Body, Frame};
use nozdormu_edge_upstream::{BoxBody, UpstreamError, empty_body, full_body};

use crate::body_spool::{
    CutThroughWafBody, SPOOL_IO_BATCH_BYTES, SpooledFileBody, WafOverflowMode,
    open_and_write_spool, write_spool_batch,
};
use crate::hooks::PipelineContext;

/// Returns `true` when Phase 2 must asynchronously buffer and inspect the request body.
///
/// Inspects bodies on **all** HTTP methods (including `GET`/`HEAD`) whenever the client actually
/// supplies a non-empty request body stream (`!req.body().is_end_stream()`), closing the
/// `GET`-with-body WAF bypass while keeping zero overhead on normal empty `GET`/`HEAD` requests.
#[inline]
pub(crate) fn should_read_waf_request_body(
    ctx: &PipelineContext<'_>,
    req: &Request<BoxBody>,
) -> bool {
    ctx.waf_tx
        .as_ref()
        .is_some_and(|waf_tx| waf_tx.is_request_body_accessible() && !req.body().is_end_stream())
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

/// Executes 3-tier adaptive WAF Phase 2 on `req` before forwarding to origin.
///
/// - **Tier 1 (`<= 64 KiB`) & Tier 2 (`64 KiB ..= in_memory_limit_bytes`)**: streams chunks
///   incrementally into `waf_tx.write_request_body` while holding a single refcounted `Vec<Bytes>`.
/// - **Tier 3a (`WafOverflowMode::TempFile`, default)**: flushes overflowing bodies to an unlinked
///   temporary file via `spawn_blocking`, immediately drops the `Vec<Bytes>` RAM buffer, inspects
///   the entire remaining body (returning `403` with **0 bytes to origin** on block), and replays
///   the file in `64 KiB` chunks with exact `Content-Length` on allow.
/// - **Tier 3b (`WafOverflowMode::CutThrough`, opt-in)**: streams chunks to origin strictly after
///   each chunk passes WAF inspection, aborting the upstream stream on mid-stream block.
#[allow(clippy::too_many_lines)]
pub(crate) async fn run_waf_phase2(
    ctx: &mut PipelineContext<'_>,
    req: &mut Request<BoxBody>,
) -> Option<Response<BoxBody>> {
    if !should_read_waf_request_body(ctx, req) {
        return run_waf_phase2_no_body(ctx);
    }

    let (limit, reject_on_limit) = {
        let waf_tx = ctx.waf_tx.as_ref()?;
        (
            waf_tx.request_body_limit(),
            waf_tx.request_body_reject_on_limit(),
        )
    };

    if reject_on_limit
        && let Some(cl) = req
            .headers()
            .get(CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.trim().parse::<u64>().ok())
        && cl > limit as u64
    {
        return Some(waf_error_response(
            StatusCode::PAYLOAD_TOO_LARGE,
            "request body exceeds SecRequestBodyLimit",
        ));
    }

    let spool_gov = std::sync::Arc::clone(ctx.waf_spool);
    let in_mem_limit = spool_gov.config().in_memory_limit_bytes;
    let overflow_mode = spool_gov.config().overflow_mode;
    let mut body = std::mem::replace(req.body_mut(), empty_body());
    let mut frames: Vec<Bytes> = Vec::new();
    let mut total_bytes = 0usize;
    let mut hit_limit = false;
    let mut overflowed = false;

    while let Some(frame_res) = body.frame().await {
        let Ok(frame) = frame_res else {
            return Some(waf_error_response(
                StatusCode::BAD_REQUEST,
                "request body stream error",
            ));
        };
        let Some(data) = frame.into_data().ok().filter(|d| !d.is_empty()) else {
            continue;
        };
        let next_total = total_bytes.saturating_add(data.len());
        if next_total > limit {
            if reject_on_limit {
                return Some(waf_error_response(
                    StatusCode::PAYLOAD_TOO_LARGE,
                    "request body exceeds SecRequestBodyLimit",
                ));
            }
            let rem = limit.saturating_sub(total_bytes);
            if rem > 0 {
                let waf_tx = ctx.waf_tx.as_mut()?;
                match waf_tx.write_request_body(&data[..rem]) {
                    Ok((Some(intr), _)) => return Some(waf_interruption_response(&intr)),
                    Ok((None, _)) => {}
                    Err(_) => {
                        return Some(waf_error_response(
                            StatusCode::BAD_REQUEST,
                            "request body inspection failed",
                        ));
                    }
                }
            }
            frames.push(data);
            total_bytes = next_total;
            hit_limit = true;
            break;
        }

        let waf_tx = ctx.waf_tx.as_mut()?;
        match waf_tx.write_request_body(&data) {
            Ok((Some(intr), _)) => return Some(waf_interruption_response(&intr)),
            Ok((None, _)) => {}
            Err(_) => {
                return Some(waf_error_response(
                    StatusCode::BAD_REQUEST,
                    "request body inspection failed",
                ));
            }
        }
        frames.push(data);
        total_bytes = next_total;
        if total_bytes > in_mem_limit {
            overflowed = true;
            break;
        }
    }

    if !overflowed {
        let waf_tx = ctx.waf_tx.as_mut()?;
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
        return None;
    }

    // Tier 3b: Opt-in cut-through streaming mode.
    if overflow_mode == WafOverflowMode::CutThrough {
        let waf_tx = ctx.waf_tx.take()?;
        let cut_body = CutThroughWafBody::spawn(frames, body, waf_tx, total_bytes, limit);
        *req.body_mut() = BoxBody::boxed(cut_body);
        return None;
    }

    // Tier 3a (default): TempFile spooling (boxed so Tier 1/2 hot-path futures stay small).
    Box::pin(run_waf_phase2_tempfile(
        ctx,
        req,
        spool_gov,
        body,
        frames,
        total_bytes,
        limit,
        reject_on_limit,
        hit_limit,
    ))
    .await
}

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
async fn run_waf_phase2_tempfile(
    ctx: &mut PipelineContext<'_>,
    req: &mut Request<BoxBody>,
    spool_gov: std::sync::Arc<crate::body_spool::WafSpoolGovernor>,
    mut body: BoxBody,
    frames: Vec<Bytes>,
    mut total_bytes: usize,
    limit: usize,
    reject_on_limit: bool,
    mut hit_limit: bool,
) -> Option<Response<BoxBody>> {
    let Some(mut guard) = spool_gov.try_begin_spool(total_bytes as u64) else {
        return Some(waf_error_response(
            StatusCode::SERVICE_UNAVAILABLE,
            "WAF spool quota exhausted",
        ));
    };
    let Ok(mut file) = open_and_write_spool(spool_gov.spool_dir().to_path_buf(), frames).await
    else {
        return Some(waf_error_response(
            StatusCode::SERVICE_UNAVAILABLE,
            "failed to open WAF spool file",
        ));
    };
    // `frames` was moved into `open_and_write_spool` and dropped immediately after flush.

    let mut batch: Vec<Bytes> = Vec::new();
    let mut batch_bytes = 0usize;
    while let Some(frame_res) = body.frame().await {
        let Ok(frame) = frame_res else {
            return Some(waf_error_response(
                StatusCode::BAD_REQUEST,
                "request body stream error",
            ));
        };
        let Some(data) = frame.into_data().ok().filter(|d| !d.is_empty()) else {
            continue;
        };
        let next_total = total_bytes.saturating_add(data.len());
        if next_total > limit {
            if reject_on_limit {
                return Some(waf_error_response(
                    StatusCode::PAYLOAD_TOO_LARGE,
                    "request body exceeds SecRequestBodyLimit",
                ));
            }
            let rem = limit.saturating_sub(total_bytes);
            if rem > 0 {
                let waf_tx = ctx.waf_tx.as_mut()?;
                match waf_tx.write_request_body(&data[..rem]) {
                    Ok((Some(intr), _)) => return Some(waf_interruption_response(&intr)),
                    Ok((None, _)) => {}
                    Err(_) => {
                        return Some(waf_error_response(
                            StatusCode::BAD_REQUEST,
                            "request body inspection failed",
                        ));
                    }
                }
            }
            if !guard.try_add_bytes(data.len() as u64) {
                return Some(waf_error_response(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "WAF spool byte quota exhausted",
                ));
            }
            batch.push(data);
            total_bytes = next_total;
            hit_limit = true;
            break;
        }

        let waf_tx = ctx.waf_tx.as_mut()?;
        match waf_tx.write_request_body(&data) {
            Ok((Some(intr), _)) => return Some(waf_interruption_response(&intr)),
            Ok((None, _)) => {}
            Err(_) => {
                return Some(waf_error_response(
                    StatusCode::BAD_REQUEST,
                    "request body inspection failed",
                ));
            }
        }
        if !guard.try_add_bytes(data.len() as u64) {
            return Some(waf_error_response(
                StatusCode::SERVICE_UNAVAILABLE,
                "WAF spool byte quota exhausted",
            ));
        }
        batch_bytes = batch_bytes.saturating_add(data.len());
        batch.push(data);
        total_bytes = next_total;

        if batch_bytes >= SPOOL_IO_BATCH_BYTES {
            let flush_batch = std::mem::take(&mut batch);
            batch_bytes = 0;
            let Ok(updated) = write_spool_batch(file, flush_batch).await else {
                return Some(waf_error_response(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "failed to write WAF spool file",
                ));
            };
            file = updated;
        }
    }

    if !batch.is_empty() {
        let Ok(updated) = write_spool_batch(file, batch).await else {
            return Some(waf_error_response(
                StatusCode::SERVICE_UNAVAILABLE,
                "failed to flush WAF spool file",
            ));
        };
        file = updated;
    }

    let waf_tx = ctx.waf_tx.as_mut()?;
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

    if hit_limit && !body.is_end_stream() {
        let spooled = BoxBody::boxed(SpooledFileBody::spawn(file, total_bytes as u64, guard));
        *req.body_mut() = BoxBody::boxed(ChainedTailBody {
            prefix: spooled,
            tail: body,
        });
    } else {
        req.headers_mut().remove(TRANSFER_ENCODING);
        if let Ok(val) = HeaderValue::from_str(&total_bytes.to_string()) {
            req.headers_mut().insert(CONTENT_LENGTH, val);
        }
        *req.body_mut() = BoxBody::boxed(SpooledFileBody::spawn(file, total_bytes as u64, guard));
    }

    None
}

struct ChainedTailBody {
    prefix: BoxBody,
    tail: BoxBody,
}

impl Body for ChainedTailBody {
    type Data = Bytes;
    type Error = UpstreamError;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        match Pin::new(&mut self.prefix).poll_frame(cx) {
            Poll::Ready(Some(res)) => Poll::Ready(Some(res)),
            Poll::Ready(None) => Pin::new(&mut self.tail).poll_frame(cx),
            Poll::Pending => Poll::Pending,
        }
    }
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

/// Executes WAF Phase 5 OCSF logging if a [`WafSession`](crate::waf::WafSession) is active on `ctx`.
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
