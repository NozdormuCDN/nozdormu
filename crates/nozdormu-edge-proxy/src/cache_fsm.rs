//! Stage 2 Cache FSM integration for [`ProxyPipeline`](crate::ProxyPipeline):
//! - Two-phase `Vary` lookup & `UncacheablePredictor` bypass
//! - Per-chunk `CacheLock` + `watch` streaming + `Dangling` self-healing
//! - Aligned `206 Partial Content` chunk fetch & range assembly
//! - Conditional `304 Not Modified` in-place revival, `SWR` background refresh, and `SIE` fallback

use std::collections::HashSet;
use std::pin::Pin;
use std::sync::{Arc, Weak};
use std::task::{Context, Poll};

use bytes::{Bytes, BytesMut};
use http::header::{
    ACCEPT_RANGES, CONTENT_LENGTH, CONTENT_RANGE, IF_MODIFIED_SINCE, IF_NONE_MATCH, RANGE,
};
use http::{HeaderMap, HeaderName, HeaderValue, Method, Request, Response, StatusCode, Uri};
use http_body_util::BodyExt as _;
use hyper::body::{Body, Frame, SizeHint};
use nozdormu_edge_cache::{
    ByteRange, CacheEngine, CacheKey, CacheStatus, Cacheability, ChunkKey, FrameBatch,
    HeaderWaitOutcome, InvalidationState, LockOutcome, ObjectMeta, PrefetchFetcher, PrefetchFuture,
    PrefetchTask, PrimaryKey, RangeParseResult, TtlState, VarianceKey, VarySpec, WritePermit,
    X_CACHE_HEADER, build_object_meta, classify_response_cacheability, extract_vary_headers,
    normalize_purge_path, parse_byte_range, parse_cache_control, parse_content_range,
    parse_open_byte_range, request_matches_bypass_cookie, unix_now_ms,
};
use nozdormu_edge_upstream::{
    BoxBody, SendOptions, UpstreamError, UpstreamPoolManager, empty_body, full_body,
};
use nozdormu_proto::{EdgeSiteConfig, UpstreamPoolId};
use parking_lot::Mutex;

use crate::headers::{
    apply_forwarding_headers, clean_hop_by_hop_headers, normalize_outbound_uri,
    normalize_outbound_uri_in_place,
};
use crate::hooks::PipelineContext;
use crate::pipeline::{ConnContext, IngressProtocol, ProxyPipeline, SHIELD_HOP_HEADER};
use crate::waf_hook::{run_waf_phase2, run_waf_phase3, run_waf_phase3_and_4, run_waf_phase4};

/// Tracks in-flight background `SWR` revalidations so concurrent stale hits coalesce into one
/// origin refresh per [`CacheKey`].
#[derive(Debug, Default)]
pub(crate) struct SwrTracker {
    inflight: Mutex<HashSet<CacheKey>>,
}

impl SwrTracker {
    fn try_enter(&self, key: CacheKey) -> bool {
        self.inflight.lock().insert(key)
    }

    fn leave(&self, key: &CacheKey) {
        self.inflight.lock().remove(key);
    }
}

/// [`PrefetchFetcher`] implementation backed by a weak reference to [`ProxyPipeline`].
pub(crate) struct PipelinePrefetchFetcher {
    pub(crate) pipeline: Weak<ProxyPipeline>,
}

impl PrefetchFetcher for PipelinePrefetchFetcher {
    fn warm(&self, task: PrefetchTask) -> PrefetchFuture<'_> {
        Box::pin(async move {
            let Some(pipeline) = self.pipeline.upgrade() else {
                return;
            };
            let Some(site) = pipeline.sites_snapshot().find_by_id(&task.site_id) else {
                return;
            };
            let Some(host) = site.hosts.first().cloned() else {
                return;
            };
            let normalized_path = normalize_purge_path(&task.url);
            let Ok(uri) = normalized_path.parse::<Uri>() else {
                return;
            };
            let Ok(req) = Request::builder()
                .method(Method::GET)
                .uri(uri)
                .header(http::header::HOST, host.as_str())
                .body(empty_body())
            else {
                return;
            };
            let conn_ctx = ConnContext {
                client_addr: std::net::SocketAddr::from(([127, 0, 0, 1], 0)),
                local_addr: std::net::SocketAddr::from(([127, 0, 0, 1], 0)),
                is_tls: false,
                tls_sni: None,
                protocol: IngressProtocol::Http1,
            };
            let resp = Box::pin(pipeline.handle(req, &conn_ctx)).await;
            let _ = resp.into_body().collect().await;
        })
    }
}

/// Parameters resolved before entering the cache FSM.
pub(crate) struct CacheRequestMeta {
    pub(crate) primary_key: PrimaryKey,
    pub(crate) host: String,
    pub(crate) url_key: String,
    pub(crate) target_pool: UpstreamPoolId,
    pub(crate) next_hop: Option<u32>,
    pub(crate) raw_range: Option<String>,
    pub(crate) is_head: bool,
    pub(crate) t1_epoch: u64,
    pub(crate) t1_purge_seq: u64,
}

/// Synchronously serves a fresh L1 RAM cache hit (`0`-byte or single-chunk `<= 1 MiB`) without
/// allocating `String` keys or boxing an async state machine.
pub(crate) fn try_serve_l1_fresh_hit_sync(
    cache: &CacheEngine,
    site: &EdgeSiteConfig,
    is_tls: bool,
    host: &str,
    req: &Request<BoxBody>,
    bypass_cache: bool,
) -> Option<Response<BoxBody>> {
    let method = req.method();
    let is_head = *method == Method::HEAD;
    if !site.cache_policy.enabled
        || bypass_cache
        || (*method != Method::GET && !is_head)
        || (!is_head && req.headers().contains_key(RANGE))
        || request_matches_bypass_cookie(req.headers(), &site.cache_policy.bypass_cookies)
        || parse_cache_control(req.headers()).no_store
    {
        return None;
    }

    let scheme = if is_tls { "https" } else { "http" };
    let path_and_query = req
        .uri()
        .path_and_query()
        .map_or("/", http::uri::PathAndQuery::as_str);
    let primary_key = PrimaryKey::compute(
        site.id.as_str(),
        method.as_str(),
        scheme,
        host,
        path_and_query,
    );
    let cache_key = cache.resolve_cache_key(primary_key, req.headers(), &site.cache_policy)?;
    let meta = cache.lookup_meta(&cache_key)?;
    if cache.check_watermarks(&meta) != InvalidationState::Valid {
        return None;
    }
    if meta.ttl_state(unix_now_ms()) != TtlState::Fresh {
        return None;
    }

    if is_head {
        let mut resp = build_response_from_meta(&meta, empty_body());
        if let Some(len) = meta.content_length
            && let Ok(val) = HeaderValue::from_str(&len.to_string())
        {
            resp.headers_mut().insert(CONTENT_LENGTH, val);
        }
        resp.headers_mut()
            .insert(ACCEPT_RANGES, HeaderValue::from_static("bytes"));
        inject_xcache(&mut resp, CacheStatus::Hit);
        return Some(resp);
    }

    if meta.total_chunks == Some(0) {
        let mut resp = build_response_from_meta(&meta, empty_body());
        resp.headers_mut()
            .insert(CONTENT_LENGTH, HeaderValue::from_static("0"));
        resp.headers_mut()
            .insert(ACCEPT_RANGES, HeaderValue::from_static("bytes"));
        inject_xcache(&mut resp, CacheStatus::Hit);
        return Some(resp);
    }

    if meta.total_chunks == Some(1)
        && meta.has_chunk(0)
        && let Some(chunk0) = cache.get_chunk(&ChunkKey::new(meta.cache_key, 0))
    {
        let mut resp = build_response_from_meta(&meta, full_body(chunk0));
        if let Some(len) = meta.content_length
            && let Ok(val) = HeaderValue::from_str(&len.to_string())
        {
            resp.headers_mut().insert(CONTENT_LENGTH, val);
        }
        resp.headers_mut()
            .insert(ACCEPT_RANGES, HeaderValue::from_static("bytes"));
        inject_xcache(&mut resp, CacheStatus::Hit);
        return Some(resp);
    }

    None
}

/// Executes the Stage 2 Cache FSM for a cache-eligible request.
#[allow(clippy::too_many_lines)]
pub(crate) async fn handle_cached_request(
    pipeline: &ProxyPipeline,
    cache: &Arc<CacheEngine>,
    swr_tracker: &Arc<SwrTracker>,
    ctx: &mut PipelineContext<'_>,
    mut req: Request<BoxBody>,
    target_pool: UpstreamPoolId,
    next_hop: Option<u32>,
) -> Response<BoxBody> {
    // 1. Check bypass policies (method, site cache enabled, rule bypass, bypass_cookies, no-store)
    let is_head = req.method() == Method::HEAD;
    if !ctx.site.cache_policy.enabled
        || ctx.bypass_cache
        || (req.method() != Method::GET && !is_head)
        || request_matches_bypass_cookie(req.headers(), &ctx.site.cache_policy.bypass_cookies)
        || parse_cache_control(req.headers()).no_store
    {
        return forward_bypass(pipeline, ctx, req, &target_pool, next_hop, true).await;
    }

    let scheme = if ctx.conn.is_tls { "https" } else { "http" };
    let path_and_query = req
        .uri()
        .path_and_query()
        .map_or("/", http::uri::PathAndQuery::as_str)
        .to_owned();
    let primary_key = PrimaryKey::compute(
        ctx.site.id.as_str(),
        req.method().as_str(),
        scheme,
        &ctx.host,
        &path_and_query,
    );

    // 2. UncacheablePredictor fast bypass (skips CacheLock queues cleanly)
    if cache.predictor().is_uncacheable(&primary_key) {
        return forward_bypass(pipeline, ctx, req, &target_pool, next_hop, true).await;
    }

    let raw_range = if is_head {
        None
    } else {
        req.headers()
            .get(RANGE)
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned)
    };

    let (t1_epoch, t1_purge_seq) = cache.current_t1_stamp();
    let req_meta = CacheRequestMeta {
        primary_key,
        host: ctx.host.clone(),
        url_key: path_and_query,
        target_pool,
        next_hop,
        raw_range,
        is_head,
        t1_epoch,
        t1_purge_seq,
    };

    // 3. Two-phase Vary resolution
    let Some(cache_key) =
        cache.resolve_cache_key(primary_key, req.headers(), &ctx.site.cache_policy)
    else {
        return forward_bypass(
            pipeline,
            ctx,
            req,
            &req_meta.target_pool,
            req_meta.next_hop,
            true,
        )
        .await;
    };

    // 4. Lookup ObjectMeta + check watermarks + TTL state
    let now_ms = unix_now_ms();
    if let Some(meta) = cache.lookup_meta(&cache_key) {
        let inv = cache.check_watermarks(&meta);
        match inv {
            InvalidationState::Deleted => {
                // Hard deleted -> treat as cold MISS
            }
            InvalidationState::Expired => {
                return handle_expired_revalidation(
                    pipeline, cache, ctx, req, &req_meta, cache_key, meta, now_ms, false,
                )
                .await;
            }
            InvalidationState::Valid => match meta.ttl_state(now_ms) {
                TtlState::Fresh => {
                    return serve_cached_meta(
                        pipeline,
                        cache,
                        ctx,
                        &req_meta,
                        &meta,
                        CacheStatus::Hit,
                    )
                    .await;
                }
                TtlState::StaleWhileRevalidate => {
                    spawn_background_swr(
                        pipeline,
                        cache,
                        swr_tracker,
                        ctx.site,
                        &req_meta,
                        &req,
                        cache_key,
                        meta.clone(),
                    );
                    return serve_cached_meta(
                        pipeline,
                        cache,
                        ctx,
                        &req_meta,
                        &meta,
                        CacheStatus::Stale,
                    )
                    .await;
                }
                TtlState::StaleIfErrorOnly => {
                    return handle_expired_revalidation(
                        pipeline, cache, ctx, req, &req_meta, cache_key, meta, now_ms, true,
                    )
                    .await;
                }
                TtlState::Expired => {
                    return handle_expired_revalidation(
                        pipeline, cache, ctx, req, &req_meta, cache_key, meta, now_ms, false,
                    )
                    .await;
                }
            },
        }
    }

    // 5. Cold Range request handling (aligned 1 MiB chunk origin fetch)
    if let Some(range_hdr) = &req_meta.raw_range
        && let Some((req_start, req_end_opt)) = parse_open_byte_range(range_hdr)
    {
        return handle_cold_range_miss(
            pipeline,
            cache,
            ctx,
            req,
            &req_meta,
            cache_key,
            req_start,
            req_end_opt,
        )
        .await;
    }

    // 6. Cold non-Range miss with per-ChunkKey CacheLock + watch streaming + Dangling recovery
    handle_cold_full_miss(pipeline, cache, ctx, &mut req, &req_meta, cache_key).await
}

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
async fn handle_cold_full_miss(
    pipeline: &ProxyPipeline,
    cache: &Arc<CacheEngine>,
    ctx: &mut PipelineContext<'_>,
    req: &mut Request<BoxBody>,
    req_meta: &CacheRequestMeta,
    mut cache_key: CacheKey,
) -> Response<BoxBody> {
    let mut attempts = 0usize;
    loop {
        attempts += 1;
        let chunk0_key = ChunkKey::new(cache_key, 0);
        match cache.acquire_chunk_lock(
            chunk0_key,
            req_meta.t1_epoch,
            req_meta.t1_purge_seq,
            ctx.site.id.as_str(),
            &req_meta.url_key,
        ) {
            LockOutcome::Wait(mut watcher) => {
                match watcher.wait_headers().await {
                    HeaderWaitOutcome::Ready(meta) => {
                        // Two-phase Vary verification for concurrent followers
                        if !meta.vary_headers.is_empty() {
                            let actual_var =
                                VarianceKey::compute(&meta.vary_headers, req.headers());
                            let expected_key = CacheKey::new(req_meta.primary_key, actual_var);
                            if expected_key != meta.cache_key {
                                cache_key = expected_key;
                                if let Some(existing) = cache.lookup_meta(&cache_key)
                                    && cache.check_watermarks(&existing) == InvalidationState::Valid
                                    && existing.ttl_state(unix_now_ms()) == TtlState::Fresh
                                {
                                    return serve_cached_meta(
                                        pipeline,
                                        cache,
                                        ctx,
                                        req_meta,
                                        &existing,
                                        CacheStatus::Hit,
                                    )
                                    .await;
                                }
                                if attempts < 8 {
                                    continue;
                                }
                            }
                        }
                        return stream_from_watcher(
                            pipeline,
                            cache,
                            req_meta,
                            &meta,
                            watcher,
                            CacheStatus::Hit,
                        );
                    }
                    HeaderWaitOutcome::Dangling => {
                        if attempts < 16 {
                            continue;
                        }
                        return plain_error(
                            StatusCode::BAD_GATEWAY,
                            "cache singleflight recovery exceeded",
                        );
                    }
                    HeaderWaitOutcome::UncacheableBypass => {
                        let cloned = clone_empty_request(req);
                        return forward_bypass(
                            pipeline,
                            ctx,
                            cloned,
                            &req_meta.target_pool,
                            req_meta.next_hop,
                            true,
                        )
                        .await;
                    }
                    HeaderWaitOutcome::Failed => {
                        return plain_error(StatusCode::BAD_GATEWAY, "upstream fetch failed");
                    }
                }
            }
            LockOutcome::Write(permit) => {
                // Re-check cache after acquiring lock in case a prior writer just finished
                if let Some(meta) = cache.lookup_meta(&cache_key)
                    && cache.check_watermarks(&meta) == InvalidationState::Valid
                    && meta.ttl_state(unix_now_ms()) == TtlState::Fresh
                {
                    permit.finish(Some(Arc::new(meta.clone())));
                    return serve_cached_meta(
                        pipeline,
                        cache,
                        ctx,
                        req_meta,
                        &meta,
                        CacheStatus::Hit,
                    )
                    .await;
                }

                let mut outbound = clone_request_with_body(req);
                prepare_outbound_request(&mut outbound, ctx, req_meta.next_hop);
                if let Some(mut resp) = run_waf_phase2(ctx, &mut outbound).await {
                    permit.abort_uncacheable();
                    inject_xcache(&mut resp, CacheStatus::Bypass);
                    return resp;
                }
                if let Some(hooks) = pipeline.hooks()
                    && let Some(mut resp) = hooks.on_upstream_send(ctx, &mut outbound).await
                {
                    permit.abort_uncacheable();
                    inject_xcache(&mut resp, CacheStatus::Bypass);
                    return resp;
                }

                let send_opts = SendOptions {
                    force_h1: false,
                    connect_timeout: None,
                };
                let upstream_res = match pipeline
                    .upstreams()
                    .send_request_with_host(&req_meta.target_pool, &ctx.host, outbound, send_opts)
                    .await
                {
                    Ok(res) => res,
                    Err(err) => {
                        permit.fail();
                        ctx.upstream_error = true;
                        return plain_error(map_upstream_error(&err), &err.to_string());
                    }
                };

                let mut resp = upstream_res.response;
                clean_hop_by_hop_headers(resp.headers_mut(), false);
                if let Some(blocked) = run_waf_phase3(ctx, &resp) {
                    permit.abort_uncacheable();
                    return blocked;
                }
                let status = resp.status();
                let cc = parse_cache_control(resp.headers());

                match classify_response_cacheability(
                    status,
                    resp.headers(),
                    &ctx.site.cache_policy,
                    &cc,
                ) {
                    Cacheability::UncacheableDynamic => {
                        cache.predictor().mark_uncacheable(req_meta.primary_key);
                        if ctx.site.cache_policy.respect_vary
                            && resp
                                .headers()
                                .get_all(http::header::VARY)
                                .iter()
                                .filter_map(|v| v.to_str().ok())
                                .any(|raw| raw.split(',').any(|t| t.trim() == "*"))
                        {
                            cache.vary_index().put(req_meta.primary_key, VarySpec::Star);
                        }
                        permit.abort_uncacheable();
                        if let Some(blocked) = run_waf_phase4(ctx, &mut resp).await {
                            return blocked;
                        }
                        inject_xcache(&mut resp, CacheStatus::Bypass);
                        return resp;
                    }
                    Cacheability::UncacheableTransient => {
                        permit.abort_uncacheable();
                        if let Some(blocked) = run_waf_phase4(ctx, &mut resp).await {
                            return blocked;
                        }
                        inject_xcache(&mut resp, CacheStatus::Bypass);
                        return resp;
                    }
                    Cacheability::Cacheable => {}
                }

                let Some(vary_headers) =
                    extract_vary_headers(resp.headers(), &ctx.site.cache_policy)
                else {
                    cache.predictor().mark_uncacheable(req_meta.primary_key);
                    cache.vary_index().put(req_meta.primary_key, VarySpec::Star);
                    permit.abort_uncacheable();
                    if let Some(blocked) = run_waf_phase4(ctx, &mut resp).await {
                        return blocked;
                    }
                    inject_xcache(&mut resp, CacheStatus::Bypass);
                    return resp;
                };

                if let Some(blocked) = run_waf_phase4(ctx, &mut resp).await {
                    permit.abort_uncacheable();
                    return blocked;
                }

                let actual_variance = VarianceKey::compute(&vary_headers, req.headers());
                let actual_cache_key = CacheKey::new(req_meta.primary_key, actual_variance);
                let content_length = resp
                    .headers()
                    .get(CONTENT_LENGTH)
                    .and_then(|v| v.to_str().ok())
                    .and_then(|s| s.trim().parse::<u64>().ok());
                let chunk_size = u32::try_from(cache.chunk_size()).unwrap_or(1_048_576);
                let mut meta = build_object_meta(
                    actual_cache_key,
                    ctx.site.id.as_str(),
                    &req_meta.url_key,
                    status,
                    resp.headers(),
                    &ctx.site.cache_policy,
                    ctx.override_cache_ttl_secs,
                    vary_headers,
                    content_length,
                    chunk_size,
                    unix_now_ms(),
                    cache.next_seq(),
                );
                meta.cache_epoch = req_meta.t1_epoch;

                if req_meta.is_head {
                    let _ = cache.put_meta_for_t1(
                        meta.clone(),
                        req_meta.t1_epoch,
                        Some(req_meta.t1_purge_seq),
                    );
                    permit.finish(Some(Arc::new(meta)));
                    inject_xcache(&mut resp, CacheStatus::Miss);
                    return resp;
                }

                // T4 atomic gate: verify active cache_epoch and watermarks under lock before
                // persisting metadata or letting waiting readers treat it as cached.
                if !cache.put_meta_for_t1(
                    meta.clone(),
                    req_meta.t1_epoch,
                    Some(req_meta.t1_purge_seq),
                ) {
                    permit.abort_uncacheable();
                    inject_xcache(&mut resp, CacheStatus::Bypass);
                    return resp;
                }
                permit.publish_headers(Arc::new(meta.clone()));

                let (parts, upstream_body) = resp.into_parts();
                let fill_body = CacheFillBody::new(
                    upstream_body,
                    Arc::clone(cache),
                    meta,
                    req_meta.t1_epoch,
                    req_meta.t1_purge_seq,
                    permit,
                    ctx.site.cache_policy.max_object_bytes,
                );
                let mut out_resp = Response::from_parts(parts, BoxBody::boxed(fill_body));
                inject_xcache(&mut out_resp, CacheStatus::Miss);
                return out_resp;
            }
        }
    }
}

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
async fn handle_expired_revalidation(
    pipeline: &ProxyPipeline,
    cache: &Arc<CacheEngine>,
    ctx: &mut PipelineContext<'_>,
    mut req: Request<BoxBody>,
    req_meta: &CacheRequestMeta,
    cache_key: CacheKey,
    mut meta: ObjectMeta,
    now_ms: u64,
    allow_sie: bool,
) -> Response<BoxBody> {
    let chunk0_key = ChunkKey::new(cache_key, 0);
    let permit = match cache.acquire_chunk_lock(
        chunk0_key,
        req_meta.t1_epoch,
        req_meta.t1_purge_seq,
        ctx.site.id.as_str(),
        &req_meta.url_key,
    ) {
        LockOutcome::Write(p) => p,
        LockOutcome::Wait(mut watcher) => match watcher.wait_headers().await {
            HeaderWaitOutcome::Ready(m) => {
                return stream_from_watcher(
                    pipeline,
                    cache,
                    req_meta,
                    &m,
                    watcher,
                    CacheStatus::Expired,
                );
            }
            HeaderWaitOutcome::Failed if allow_sie && meta.has_all_chunks() => {
                return serve_cached_meta(
                    pipeline,
                    cache,
                    ctx,
                    req_meta,
                    &meta,
                    CacheStatus::Stale,
                )
                .await;
            }
            _ => {
                return forward_bypass(
                    pipeline,
                    ctx,
                    req,
                    &req_meta.target_pool,
                    req_meta.next_hop,
                    true,
                )
                .await;
            }
        },
    };

    let mut outbound = clone_request_with_body(&mut req);
    prepare_outbound_request(&mut outbound, ctx, req_meta.next_hop);
    // Strip client Range so conditional revalidation refreshes the canonical object cleanly.
    outbound.headers_mut().remove(RANGE);
    attach_conditional_headers(outbound.headers_mut(), &meta);
    if let Some(mut resp) = run_waf_phase2(ctx, &mut outbound).await {
        permit.abort_uncacheable();
        inject_xcache(&mut resp, CacheStatus::Bypass);
        return resp;
    }

    let lb_key = format!("{}{}", ctx.host, outbound.uri());
    let upstream_res = pipeline
        .upstreams()
        .send_request(
            &req_meta.target_pool,
            &lb_key,
            outbound,
            SendOptions {
                force_h1: false,
                connect_timeout: None,
            },
        )
        .await;

    let Ok(upstream_res) = upstream_res else {
        if allow_sie && now_ms < meta.sie_until_ms && meta.has_all_chunks() {
            permit.fail();
            return serve_cached_meta(pipeline, cache, ctx, req_meta, &meta, CacheStatus::Stale)
                .await;
        }
        permit.fail();
        ctx.upstream_error = true;
        return match upstream_res {
            Err(err) => plain_error(map_upstream_error(&err), &err.to_string()),
            Ok(_) => unreachable!(),
        };
    };

    let mut resp = upstream_res.response;
    clean_hop_by_hop_headers(resp.headers_mut(), false);

    // SIE fallback on upstream 5xx!
    if resp.status().is_server_error()
        && allow_sie
        && now_ms < meta.sie_until_ms
        && meta.has_all_chunks()
    {
        permit.fail();
        return serve_cached_meta(pipeline, cache, ctx, req_meta, &meta, CacheStatus::Stale).await;
    }

    // Conditional 304 Not Modified: revive stored object metadata & TTL in place!
    if resp.status() == StatusCode::NOT_MODIFIED {
        ctx.cache_revalidated = true;
        meta.revive_from_304(
            resp.headers(),
            &ctx.site.cache_policy,
            ctx.override_cache_ttl_secs,
            unix_now_ms(),
            cache.next_seq(),
        );
        meta.cache_epoch = req_meta.t1_epoch;
        let revived_arc = Arc::new(meta.clone());
        if !cache.put_meta_for_t1(meta.clone(), req_meta.t1_epoch, Some(req_meta.t1_purge_seq)) {
            permit.fail();
            return forward_bypass(
                pipeline,
                ctx,
                req,
                &req_meta.target_pool,
                req_meta.next_hop,
                true,
            )
            .await;
        }

        // Publish headers and cached chunk 0 frames so any coalesced waiters finish cleanly.
        permit.publish_headers(Arc::clone(&revived_arc));
        if let Some(chunk0) = cache.get_chunk(&ChunkKey::new(cache_key, 0)) {
            permit.push_frame(chunk0);
        }
        permit.finish(Some(revived_arc));

        return serve_cached_meta(pipeline, cache, ctx, req_meta, &meta, CacheStatus::Expired)
            .await;
    }

    // Origin returned full replacement response (e.g. 200 OK)
    if let Some(blocked) = run_waf_phase3(ctx, &resp) {
        permit.abort_uncacheable();
        return blocked;
    }
    let status = resp.status();
    let cc = parse_cache_control(resp.headers());
    if classify_response_cacheability(status, resp.headers(), &ctx.site.cache_policy, &cc)
        != Cacheability::Cacheable
    {
        permit.abort_uncacheable();
        if let Some(blocked) = run_waf_phase4(ctx, &mut resp).await {
            return blocked;
        }
        inject_xcache(&mut resp, CacheStatus::Expired);
        return resp;
    }

    let Some(vary_headers) = extract_vary_headers(resp.headers(), &ctx.site.cache_policy) else {
        permit.abort_uncacheable();
        if let Some(blocked) = run_waf_phase4(ctx, &mut resp).await {
            return blocked;
        }
        inject_xcache(&mut resp, CacheStatus::Expired);
        return resp;
    };

    if let Some(blocked) = run_waf_phase4(ctx, &mut resp).await {
        permit.abort_uncacheable();
        return blocked;
    }

    let actual_variance = VarianceKey::compute(&vary_headers, req.headers());
    let actual_cache_key = CacheKey::new(req_meta.primary_key, actual_variance);
    let content_length = resp
        .headers()
        .get(CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.trim().parse::<u64>().ok());
    let chunk_size = u32::try_from(cache.chunk_size()).unwrap_or(1_048_576);
    let mut new_meta = build_object_meta(
        actual_cache_key,
        ctx.site.id.as_str(),
        &req_meta.url_key,
        status,
        resp.headers(),
        &ctx.site.cache_policy,
        ctx.override_cache_ttl_secs,
        vary_headers,
        content_length,
        chunk_size,
        unix_now_ms(),
        cache.next_seq(),
    );
    new_meta.cache_epoch = req_meta.t1_epoch;

    if req_meta.is_head {
        let _ = cache.put_meta_for_t1(
            new_meta.clone(),
            req_meta.t1_epoch,
            Some(req_meta.t1_purge_seq),
        );
        permit.finish(Some(Arc::new(new_meta)));
        inject_xcache(&mut resp, CacheStatus::Expired);
        return resp;
    }

    if !cache.put_meta_for_t1(
        new_meta.clone(),
        req_meta.t1_epoch,
        Some(req_meta.t1_purge_seq),
    ) {
        permit.abort_uncacheable();
        inject_xcache(&mut resp, CacheStatus::Bypass);
        return resp;
    }
    permit.publish_headers(Arc::new(new_meta.clone()));

    let (parts, upstream_body) = resp.into_parts();
    let fill_body = CacheFillBody::new(
        upstream_body,
        Arc::clone(cache),
        new_meta,
        req_meta.t1_epoch,
        req_meta.t1_purge_seq,
        permit,
        ctx.site.cache_policy.max_object_bytes,
    );
    let mut out_resp = Response::from_parts(parts, BoxBody::boxed(fill_body));
    inject_xcache(&mut out_resp, CacheStatus::Expired);
    let _ = req.body_mut();
    out_resp
}

#[allow(clippy::too_many_arguments)]
#[allow(clippy::too_many_lines)]
fn spawn_background_swr(
    pipeline: &ProxyPipeline,
    cache: &Arc<CacheEngine>,
    swr_tracker: &Arc<SwrTracker>,
    site: &EdgeSiteConfig,
    req_meta: &CacheRequestMeta,
    req: &Request<BoxBody>,
    cache_key: CacheKey,
    mut meta: ObjectMeta,
) {
    if !swr_tracker.try_enter(cache_key) {
        return;
    }
    let Ok(sem_permit) = cache.swr_semaphore().try_acquire_owned() else {
        swr_tracker.leave(&cache_key);
        return;
    };

    let (swr_epoch, _swr_purge_seq) = cache.current_t1_stamp();
    let upstreams = Arc::clone(pipeline.upstreams());
    let cache = Arc::clone(cache);
    let tracker = Arc::clone(swr_tracker);
    let target_pool = req_meta.target_pool.clone();
    let next_hop = req_meta.next_hop;
    let url_key = req_meta.url_key.clone();
    let primary_key = req_meta.primary_key;
    let site_id = site.id.clone();
    let policy = site.cache_policy.clone();
    let req_headers = req.headers().clone();
    let mut outbound = clone_empty_request(req);
    *outbound.uri_mut() = normalize_outbound_uri(req.uri(), outbound.headers_mut());
    if outbound.version() == http::Version::HTTP_3 {
        *outbound.version_mut() = http::Version::HTTP_11;
    }
    outbound.headers_mut().remove(RANGE);
    if let Some(hop) = next_hop
        && let Ok(val) = HeaderValue::from_str(&hop.to_string())
    {
        outbound.headers_mut().insert(SHIELD_HOP_HEADER, val);
    }
    attach_conditional_headers(outbound.headers_mut(), &meta);
    let lb_key = format!("{}{}", meta.site_id, outbound.uri());

    let direct_only = nozdormu_edge_upstream::is_mesh_direct_only();
    tokio::spawn(async move {
        let work = async move {
            let _sem_guard = sem_permit;
            if let Ok(upstream_res) = upstreams
                .send_request(
                    &target_pool,
                    &lb_key,
                    outbound,
                    SendOptions {
                        force_h1: false,
                        connect_timeout: None,
                    },
                )
                .await
            {
                let mut resp = upstream_res.response;
                clean_hop_by_hop_headers(resp.headers_mut(), false);
                if resp.status() == StatusCode::NOT_MODIFIED {
                    meta.revive_from_304(
                        resp.headers(),
                        &policy,
                        None,
                        unix_now_ms(),
                        cache.next_seq(),
                    );
                    let _ = cache.put_meta_for_epoch(meta, swr_epoch);
                } else {
                    let status = resp.status();
                    let cc = parse_cache_control(resp.headers());
                    if classify_response_cacheability(status, resp.headers(), &policy, &cc)
                        == Cacheability::Cacheable
                        && let Some(vary_headers) = extract_vary_headers(resp.headers(), &policy)
                    {
                        let actual_var = VarianceKey::compute(&vary_headers, &req_headers);
                        let actual_key = CacheKey::new(primary_key, actual_var);
                        let content_len = resp
                            .headers()
                            .get(CONTENT_LENGTH)
                            .and_then(|v| v.to_str().ok())
                            .and_then(|s| s.trim().parse::<u64>().ok());
                        let chunk_size = u32::try_from(cache.chunk_size()).unwrap_or(1_048_576);
                        let mut new_meta = build_object_meta(
                            actual_key,
                            site_id.as_str(),
                            &url_key,
                            status,
                            resp.headers(),
                            &policy,
                            None,
                            vary_headers,
                            content_len,
                            chunk_size,
                            unix_now_ms(),
                            cache.next_seq(),
                        );
                        if let Ok(collected) = resp.into_body().collect().await {
                            let bytes = collected.to_bytes();
                            let len_u64 = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
                            if len_u64 <= policy.max_object_bytes {
                                store_full_bytes_into_cache(
                                    &cache,
                                    &mut new_meta,
                                    &bytes,
                                    swr_epoch,
                                );
                            }
                        }
                    }
                }
            }
        };
        if direct_only {
            Box::pin(nozdormu_edge_upstream::with_mesh_direct_only(work)).await;
        } else {
            work.await;
        }
        tracker.leave(&cache_key);
    });
}

#[allow(clippy::too_many_lines)]
async fn serve_cached_meta(
    pipeline: &ProxyPipeline,
    cache: &Arc<CacheEngine>,
    ctx: &mut PipelineContext<'_>,
    req_meta: &CacheRequestMeta,
    meta: &ObjectMeta,
    status_label: CacheStatus,
) -> Response<BoxBody> {
    if req_meta.is_head {
        let mut resp = build_response_from_meta(meta, empty_body());
        if let Some(len) = meta.content_length
            && let Ok(val) = HeaderValue::from_str(&len.to_string())
        {
            resp.headers_mut().insert(CONTENT_LENGTH, val);
        }
        resp.headers_mut()
            .insert(ACCEPT_RANGES, HeaderValue::from_static("bytes"));
        inject_xcache(&mut resp, status_label);
        return resp;
    }

    // Handle Byte Range request against cached ObjectMeta
    if let Some(raw_range) = &req_meta.raw_range
        && let Some(total_len) = meta.content_length
    {
        match parse_byte_range(raw_range, total_len) {
            RangeParseResult::Unsatisfiable => {
                let mut resp = Response::builder()
                    .status(StatusCode::RANGE_NOT_SATISFIABLE)
                    .header(CONTENT_RANGE, format!("bytes */{total_len}"))
                    .body(empty_body())
                    .unwrap_or_else(|_| Response::new(empty_body()));
                inject_xcache(&mut resp, status_label);
                return resp;
            }
            RangeParseResult::Satisfiable(byte_range) => {
                return serve_range_from_cache_or_origin(
                    pipeline,
                    cache,
                    ctx,
                    req_meta,
                    meta,
                    byte_range,
                    total_len,
                    status_label,
                )
                .await;
            }
            RangeParseResult::None => {}
        }
    }

    // Zero-copy fast path for empty or <= 1 MiB single-chunk objects!
    if meta.total_chunks == Some(0) {
        let mut resp = build_response_from_meta(meta, empty_body());
        resp.headers_mut()
            .insert(CONTENT_LENGTH, HeaderValue::from_static("0"));
        resp.headers_mut()
            .insert(ACCEPT_RANGES, HeaderValue::from_static("bytes"));
        inject_xcache(&mut resp, status_label);
        return resp;
    }

    let chunk0_key = ChunkKey::new(meta.cache_key, 0);
    if meta.total_chunks == Some(1)
        && meta.has_chunk(0)
        && let Some(chunk0) = cache.get_chunk(&chunk0_key)
    {
        let mut resp = build_response_from_meta(meta, full_body(chunk0));
        if let Some(len) = meta.content_length
            && let Ok(val) = HeaderValue::from_str(&len.to_string())
        {
            resp.headers_mut().insert(CONTENT_LENGTH, val);
        }
        resp.headers_mut()
            .insert(ACCEPT_RANGES, HeaderValue::from_static("bytes"));
        inject_xcache(&mut resp, status_label);
        return resp;
    }

    // Multi-chunk or in-flight streaming assembly (coalescing via CacheLock or aligned 206)
    let (tx, rx) = tokio::sync::mpsc::channel(8);
    let cache_clone = Arc::clone(cache);
    let meta_clone = Arc::new(meta.clone());
    let upstreams = Arc::clone(pipeline.upstreams());
    let target_pool = req_meta.target_pool.clone();
    let url_key = req_meta.url_key.clone();
    let host = req_meta.host.clone();
    let next_hop = req_meta.next_hop;
    let t1_epoch = req_meta.t1_epoch;
    let t1_purge_seq = req_meta.t1_purge_seq;

    let direct_only = nozdormu_edge_upstream::is_mesh_direct_only();
    tokio::spawn(async move {
        let fut = stream_chunks_from_idx(
            tx,
            cache_clone,
            upstreams,
            target_pool,
            host,
            url_key,
            next_hop,
            meta_clone,
            0,
            t1_epoch,
            t1_purge_seq,
        );
        if direct_only {
            Box::pin(nozdormu_edge_upstream::with_mesh_direct_only(fut)).await;
        } else {
            fut.await;
        }
    });

    let mut resp = build_response_from_meta(meta, BoxBody::boxed(ChannelBody::new(rx)));
    if let Some(len) = meta.content_length
        && let Ok(val) = HeaderValue::from_str(&len.to_string())
    {
        resp.headers_mut().insert(CONTENT_LENGTH, val);
    }
    resp.headers_mut()
        .insert(ACCEPT_RANGES, HeaderValue::from_static("bytes"));
    inject_xcache(&mut resp, status_label);
    resp
}

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
async fn serve_range_from_cache_or_origin(
    pipeline: &ProxyPipeline,
    cache: &Arc<CacheEngine>,
    ctx: &mut PipelineContext<'_>,
    req_meta: &CacheRequestMeta,
    meta: &ObjectMeta,
    byte_range: ByteRange,
    total_len: u64,
    base_status: CacheStatus,
) -> Response<BoxBody> {
    let cs = u64::from(meta.chunk_size.max(1));
    let (start_chunk, end_chunk) = byte_range.chunk_span(cs);

    let mut slices = Vec::with_capacity((end_chunk - start_chunk + 1) as usize);
    let mut fetched_any = false;

    for idx in start_chunk..=end_chunk {
        let ck = ChunkKey::new(meta.cache_key, idx);
        let chunk_bytes = if meta.has_chunk(idx)
            && let Some(b) = cache.get_chunk(&ck)
        {
            b
        } else {
            fetched_any = true;
            match fetch_and_store_aligned_chunk(
                pipeline.upstreams(),
                cache,
                &req_meta.target_pool,
                &ctx.host,
                &req_meta.url_key,
                req_meta.next_hop,
                meta,
                idx,
                req_meta.t1_epoch,
                req_meta.t1_purge_seq,
            )
            .await
            {
                Ok(b) => b,
                Err(err) => {
                    ctx.upstream_error = true;
                    return plain_error(map_upstream_error(&err), &err.to_string());
                }
            }
        };

        let chunk_base = u64::from(idx) * cs;
        let local_start = usize::try_from(byte_range.start.saturating_sub(chunk_base)).unwrap_or(0);
        let local_end_incl =
            usize::try_from(byte_range.end.saturating_sub(chunk_base)).unwrap_or(chunk_bytes.len());
        let end_excl = local_end_incl.saturating_add(1).min(chunk_bytes.len());
        if local_start < end_excl {
            slices.push(chunk_bytes.slice(local_start..end_excl));
        }
    }

    if slices.iter().map(|b| b.len() as u64).sum::<u64>() != byte_range.len() {
        return plain_error(StatusCode::BAD_GATEWAY, "incomplete cached range");
    }
    let body = if slices.len() == 1 {
        full_body(slices.pop().unwrap_or_default())
    } else {
        let (tx, rx) = tokio::sync::mpsc::channel(slices.len().max(1));
        for slice in slices {
            let _ = tx.try_send(Ok(Frame::data(slice)));
        }
        BoxBody::boxed(ChannelBody::new(rx))
    };

    let mut resp = build_response_from_meta(meta, body);
    *resp.status_mut() = StatusCode::PARTIAL_CONTENT;
    if let Ok(cr) = HeaderValue::from_str(&format!(
        "bytes {}-{}/{total_len}",
        byte_range.start, byte_range.end
    )) {
        resp.headers_mut().insert(CONTENT_RANGE, cr);
    }
    if let Ok(cl) = HeaderValue::from_str(&byte_range.len().to_string()) {
        resp.headers_mut().insert(CONTENT_LENGTH, cl);
    }
    resp.headers_mut()
        .insert(ACCEPT_RANGES, HeaderValue::from_static("bytes"));
    let diag = if fetched_any && base_status == CacheStatus::Hit {
        CacheStatus::Miss
    } else {
        base_status
    };
    inject_xcache(&mut resp, diag);
    resp
}

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
async fn handle_cold_range_miss(
    pipeline: &ProxyPipeline,
    cache: &Arc<CacheEngine>,
    ctx: &mut PipelineContext<'_>,
    req: Request<BoxBody>,
    req_meta: &CacheRequestMeta,
    cache_key: CacheKey,
    req_start: u64,
    req_end_opt: Option<u64>,
) -> Response<BoxBody> {
    let cs = u64::try_from(cache.chunk_size()).unwrap_or(1_048_576);
    let first_chunk_idx = u32::try_from(req_start / cs).unwrap_or(u32::MAX);
    let aligned_start = u64::from(first_chunk_idx) * cs;
    let aligned_end = aligned_start.saturating_add(cs).saturating_sub(1);

    let mut outbound = clone_empty_request(&req);
    prepare_outbound_request(&mut outbound, ctx, req_meta.next_hop);
    if let Ok(val) = HeaderValue::from_str(&format!("bytes={aligned_start}-{aligned_end}")) {
        outbound.headers_mut().insert(RANGE, val);
    }
    if let Some(mut resp) = run_waf_phase2(ctx, &mut outbound).await {
        inject_xcache(&mut resp, CacheStatus::Bypass);
        return resp;
    }

    let lb_key = format!("{}{}", ctx.host, outbound.uri());
    let upstream_res = match pipeline
        .upstreams()
        .send_request(
            &req_meta.target_pool,
            &lb_key,
            outbound,
            SendOptions {
                force_h1: false,
                connect_timeout: None,
            },
        )
        .await
    {
        Ok(res) => res,
        Err(err) => {
            ctx.upstream_error = true;
            return plain_error(map_upstream_error(&err), &err.to_string());
        }
    };

    let mut resp = upstream_res.response;
    clean_hop_by_hop_headers(resp.headers_mut(), false);
    if let Some(blocked) = run_waf_phase3(ctx, &resp) {
        return blocked;
    }

    if resp.status() == StatusCode::RANGE_NOT_SATISFIABLE {
        inject_xcache(&mut resp, CacheStatus::Miss);
        return resp;
    }

    if resp.status() == StatusCode::PARTIAL_CONTENT {
        let cc = parse_cache_control(resp.headers());
        if classify_response_cacheability(
            StatusCode::PARTIAL_CONTENT,
            resp.headers(),
            &ctx.site.cache_policy,
            &cc,
        ) != Cacheability::Cacheable
        {
            inject_xcache(&mut resp, CacheStatus::Bypass);
            return resp;
        }
        let content_range = resp
            .headers()
            .get(CONTENT_RANGE)
            .and_then(|v| v.to_str().ok())
            .and_then(parse_content_range);
        let Some((start, end, Some(total_len))) = content_range else {
            return plain_error(StatusCode::BAD_GATEWAY, "invalid upstream Content-Range");
        };
        if start != aligned_start || start >= total_len || end != aligned_end.min(total_len - 1) {
            return plain_error(StatusCode::BAD_GATEWAY, "unexpected upstream range");
        }

        let vary_headers =
            extract_vary_headers(resp.headers(), &ctx.site.cache_policy).unwrap_or_default();
        let actual_var = VarianceKey::compute(&vary_headers, req.headers());
        let actual_key = CacheKey::new(req_meta.primary_key, actual_var);

        let chunk_size_u32 = u32::try_from(cs).unwrap_or(1_048_576);
        let mut meta = build_object_meta(
            actual_key,
            ctx.site.id.as_str(),
            &req_meta.url_key,
            StatusCode::OK,
            resp.headers(),
            &ctx.site.cache_policy,
            ctx.override_cache_ttl_secs,
            vary_headers,
            Some(total_len),
            chunk_size_u32,
            unix_now_ms(),
            cache.next_seq(),
        );

        let Ok(collected) = resp.into_body().collect().await else {
            return plain_error(StatusCode::BAD_GATEWAY, "failed reading upstream 206 body");
        };
        let first_bytes = collected.to_bytes();
        if first_bytes.len() as u64 != end - start + 1
            || !cache.put_chunk_for_t1(
                ChunkKey::new(actual_key, first_chunk_idx),
                first_bytes,
                req_meta.t1_epoch,
                Some(req_meta.t1_purge_seq),
                &meta,
            )
        {
            return plain_error(
                StatusCode::BAD_GATEWAY,
                "incomplete or invalidated upstream range",
            );
        }
        meta.mark_chunk(first_chunk_idx);
        let _ = cache.put_meta_for_t1(meta.clone(), req_meta.t1_epoch, Some(req_meta.t1_purge_seq));

        if req_start >= total_len {
            let mut r416 = Response::builder()
                .status(StatusCode::RANGE_NOT_SATISFIABLE)
                .header(CONTENT_RANGE, format!("bytes */{total_len}"))
                .body(empty_body())
                .unwrap_or_else(|_| Response::new(empty_body()));
            inject_xcache(&mut r416, CacheStatus::Miss);
            return r416;
        }
        let end = req_end_opt
            .unwrap_or_else(|| total_len.saturating_sub(1))
            .min(total_len.saturating_sub(1));
        if end < req_start {
            let mut r416 = Response::builder()
                .status(StatusCode::RANGE_NOT_SATISFIABLE)
                .header(CONTENT_RANGE, format!("bytes */{total_len}"))
                .body(empty_body())
                .unwrap_or_else(|_| Response::new(empty_body()));
            inject_xcache(&mut r416, CacheStatus::Miss);
            return r416;
        }

        return serve_range_from_cache_or_origin(
            pipeline,
            cache,
            ctx,
            req_meta,
            &meta,
            ByteRange {
                start: req_start,
                end,
            },
            total_len,
            CacheStatus::Miss,
        )
        .await;
    }

    // Origin returned 200 OK full body instead of 206; store chunks if cacheable and slice!
    if resp.status() == StatusCode::OK {
        let status = resp.status();
        let cc = parse_cache_control(resp.headers());
        if classify_response_cacheability(status, resp.headers(), &ctx.site.cache_policy, &cc)
            == Cacheability::Cacheable
        {
            let headers = resp.headers().clone();
            if let Ok(collected) = resp.into_body().collect().await {
                let full_bytes = collected.to_bytes();
                let total_len = u64::try_from(full_bytes.len()).unwrap_or(0);
                let vary_headers =
                    extract_vary_headers(&headers, &ctx.site.cache_policy).unwrap_or_default();
                let actual_var = VarianceKey::compute(&vary_headers, req.headers());
                let actual_key = CacheKey::new(req_meta.primary_key, actual_var);
                let mut meta = build_object_meta(
                    actual_key,
                    ctx.site.id.as_str(),
                    &req_meta.url_key,
                    StatusCode::OK,
                    &headers,
                    &ctx.site.cache_policy,
                    ctx.override_cache_ttl_secs,
                    vary_headers,
                    Some(total_len),
                    u32::try_from(cs).unwrap_or(1_048_576),
                    unix_now_ms(),
                    cache.next_seq(),
                );
                store_full_bytes_into_cache(cache, &mut meta, &full_bytes, req_meta.t1_epoch);
                return serve_cached_meta(pipeline, cache, ctx, req_meta, &meta, CacheStatus::Miss)
                    .await;
            }
            return plain_error(StatusCode::BAD_GATEWAY, "upstream body failed");
        }
    }

    let _ = cache_key;
    inject_xcache(&mut resp, CacheStatus::Bypass);
    resp
}

fn invalid_range() -> UpstreamError {
    std::io::Error::new(
        std::io::ErrorKind::InvalidData,
        "inconsistent upstream range",
    )
    .into()
}

fn same_fill(a: &ObjectMeta, b: &ObjectMeta) -> bool {
    a.cache_key == b.cache_key
        && a.cache_epoch == b.cache_epoch
        && a.created_seq == b.created_seq
        && a.created_at_ms == b.created_at_ms
        && a.etag == b.etag
}

// The same chunk index can survive a purge. Only the current fill's bitmap authorizes reuse.
fn current_fill(cache: &CacheEngine, meta: &ObjectMeta) -> Result<ObjectMeta, UpstreamError> {
    cache
        .lookup_meta(&meta.cache_key)
        .filter(|latest| {
            same_fill(latest, meta) && cache.check_watermarks(latest) == InvalidationState::Valid
        })
        .ok_or_else(invalid_range)
}

#[allow(clippy::too_many_arguments)]
async fn fetch_and_store_aligned_chunk(
    upstreams: &UpstreamPoolManager,
    cache: &CacheEngine,
    target_pool: &UpstreamPoolId,
    host: &str,
    url_key: &str,
    next_hop: Option<u32>,
    meta: &ObjectMeta,
    chunk_idx: u32,
    t1_epoch: u64,
    t1_purge_seq: u64,
) -> Result<Bytes, UpstreamError> {
    let ck = ChunkKey::new(meta.cache_key, chunk_idx);
    loop {
        match cache.acquire_chunk_lock(ck, t1_epoch, t1_purge_seq, &meta.site_id, &meta.url_key) {
            LockOutcome::Wait(mut watcher) => {
                if let HeaderWaitOutcome::Ready(filling) = watcher.wait_headers().await {
                    if !same_fill(&filling, meta) {
                        return Err(invalid_range());
                    }
                    let mut out = Vec::new();
                    while let FrameBatch::Frames { frames, eof } = watcher.next_frames().await {
                        for f in frames {
                            out.extend_from_slice(&f);
                        }
                        if eof {
                            return Ok(Bytes::from(out));
                        }
                    }
                }
                if current_fill(cache, meta)?.has_chunk(chunk_idx)
                    && let Some(existing) = cache.get_chunk(&ck)
                {
                    return Ok(existing);
                }
            }
            LockOutcome::Write(permit) => {
                if current_fill(cache, meta)?.has_chunk(chunk_idx)
                    && let Some(existing) = cache.get_chunk(&ck)
                {
                    permit.push_frame(existing.clone());
                    permit.finish(Some(Arc::new(meta.clone())));
                    return Ok(existing);
                }
                return match fetch_chunk_with_permit(
                    upstreams,
                    cache,
                    target_pool,
                    host,
                    url_key,
                    next_hop,
                    meta,
                    chunk_idx,
                    permit,
                )
                .await?
                {
                    Some(bytes) => Ok(bytes),
                    None => Ok(Bytes::new()),
                };
            }
        }
    }
}

fn aligned_chunk_request(
    host: &str,
    url_key: &str,
    next_hop: Option<u32>,
    etag: Option<&str>,
    start: u64,
    end: u64,
) -> Request<BoxBody> {
    let mut req = Request::builder()
        .method(Method::GET)
        .uri(url_key)
        .header(http::header::HOST, host)
        .header(RANGE, format!("bytes={start}-{end}"))
        .body(empty_body())
        .unwrap_or_else(|_| Request::new(empty_body()));
    if let Some(tag) = etag
        && !tag.starts_with("W/")
        && let Ok(value) = HeaderValue::from_str(tag)
    {
        req.headers_mut().insert(http::header::IF_RANGE, value);
    }
    if let Some(hop) = next_hop
        && let Ok(val) = HeaderValue::from_str(&hop.to_string())
    {
        req.headers_mut().insert(SHIELD_HOP_HEADER, val);
    }
    req
}

#[allow(clippy::too_many_arguments)]
async fn fetch_chunk_with_permit(
    upstreams: &UpstreamPoolManager,
    cache: &CacheEngine,
    target_pool: &UpstreamPoolId,
    host: &str,
    url_key: &str,
    next_hop: Option<u32>,
    meta: &ObjectMeta,
    chunk_idx: u32,
    permit: WritePermit,
) -> Result<Option<Bytes>, UpstreamError> {
    let ck = ChunkKey::new(meta.cache_key, chunk_idx);
    let cs = u64::from(meta.chunk_size.max(1));
    let start = u64::from(chunk_idx) * cs;
    let end = match meta.content_length {
        Some(total) if total > 0 => start.saturating_add(cs).saturating_sub(1).min(total - 1),
        _ => start.saturating_add(cs).saturating_sub(1),
    };

    let req = aligned_chunk_request(host, url_key, next_hop, meta.etag.as_deref(), start, end);

    let lb_key = format!("{host}{url_key}");
    let upstream_res = upstreams
        .send_request(
            target_pool,
            &lb_key,
            req,
            SendOptions {
                force_h1: false,
                connect_timeout: None,
            },
        )
        .await;
    let upstream_res = match upstream_res {
        Ok(r) => r,
        Err(e) => {
            permit.fail();
            return Err(e);
        }
    };

    let resp = upstream_res.response;
    let status = resp.status();
    if status == StatusCode::RANGE_NOT_SATISFIABLE && meta.content_length.is_none() {
        let mut updated = current_fill(cache, meta)?;
        updated.total_chunks = Some(chunk_idx);
        let _ = cache.put_meta_for_epoch(updated.clone(), meta.cache_epoch);
        permit.finish(Some(Arc::new(updated)));
        return Ok(None);
    }

    let tag = resp
        .headers()
        .get(http::header::ETAG)
        .and_then(|v| v.to_str().ok());
    let extent = resp
        .headers()
        .get(CONTENT_RANGE)
        .and_then(|v| v.to_str().ok())
        .and_then(parse_content_range);
    if tag != meta.etag.as_deref()
        || tag.is_some_and(|v| v.starts_with("W/"))
        || !matches!(status, StatusCode::OK | StatusCode::PARTIAL_CONTENT)
    {
        permit.fail();
        return Err(invalid_range());
    }
    let body = resp.into_body().collect().await?.to_bytes();
    let total = if status == StatusCode::PARTIAL_CONTENT {
        let Some((s, e, Some(total))) = extent else {
            permit.fail();
            return Err(invalid_range());
        };
        if s != start || s >= total || e != end.min(total - 1) || body.len() as u64 != e - s + 1 {
            permit.fail();
            return Err(invalid_range());
        }
        total
    } else {
        body.len() as u64
    };
    if start >= total || meta.content_length.is_some_and(|len| len != total) {
        permit.fail();
        return Err(invalid_range());
    }
    let chunk_bytes = if status == StatusCode::OK {
        body.slice(
            usize::try_from(start).map_err(|_| invalid_range())?
                ..usize::try_from(end.min(total - 1) + 1).map_err(|_| invalid_range())?,
        )
    } else {
        body
    };
    let mut updated = current_fill(cache, meta)?;
    updated.content_length = Some(total);
    updated.total_chunks = Some(u32::try_from(total.div_ceil(cs)).map_err(|_| invalid_range())?);
    if !cache.put_chunk_for_epoch(ck, chunk_bytes.clone(), updated.cache_epoch, &updated) {
        permit.fail();
        return Err(invalid_range());
    }
    permit.publish_headers(Arc::new(updated.clone()));
    permit.push_frame(chunk_bytes.clone());
    updated.mark_chunk(chunk_idx);
    let _ = cache.put_meta_for_epoch(updated.clone(), updated.cache_epoch);
    permit.finish(Some(Arc::new(updated)));
    Ok(Some(chunk_bytes))
}

#[allow(clippy::too_many_lines)]
fn stream_from_watcher(
    pipeline: &ProxyPipeline,
    cache: &Arc<CacheEngine>,
    req_meta: &CacheRequestMeta,
    meta: &Arc<ObjectMeta>,
    mut watcher: nozdormu_edge_cache::ReadWatcher,
    status_label: CacheStatus,
) -> Response<BoxBody> {
    if req_meta.is_head {
        let mut resp = build_response_from_meta(meta, empty_body());
        if let Some(len) = meta.content_length
            && let Ok(val) = HeaderValue::from_str(&len.to_string())
        {
            resp.headers_mut().insert(CONTENT_LENGTH, val);
        }
        inject_xcache(&mut resp, status_label);
        return resp;
    }

    let (tx, rx) = tokio::sync::mpsc::channel(8);
    let cache_clone = Arc::clone(cache);
    let upstreams = Arc::clone(pipeline.upstreams());
    let target_pool = req_meta.target_pool.clone();
    let url_key = req_meta.url_key.clone();
    let host = req_meta.host.clone();
    let next_hop = req_meta.next_hop;
    let cache_key = meta.cache_key;
    let meta_for_task = Arc::clone(meta);
    let t1_epoch = req_meta.t1_epoch;
    let t1_purge_seq = req_meta.t1_purge_seq;

    let direct_only = nozdormu_edge_upstream::is_mesh_direct_only();
    tokio::spawn(async move {
        let work = async move {
            // 1. Drain chunk 0 frames from watcher cursor
            let mut chunk0_len = 0usize;
            loop {
                match watcher.next_frames().await {
                    FrameBatch::Frames { frames, eof } => {
                        for f in frames {
                            chunk0_len += f.len();
                            if tx.send(Ok(Frame::data(f))).await.is_err() {
                                return;
                            }
                        }
                        if eof {
                            break;
                        }
                    }
                    FrameBatch::Dangling | FrameBatch::Failed => {
                        let _ = tx.send(Err(UpstreamError::PoolNotFound(target_pool))).await;
                        return;
                    }
                }
            }

            let chunk_size = usize::try_from(meta_for_task.chunk_size.max(1)).unwrap_or(1_048_576);
            if meta_for_task.total_chunks.is_none() && chunk0_len < chunk_size {
                let refreshed = cache_clone.lookup_meta(&cache_key);
                if refreshed
                    .as_ref()
                    .is_none_or(|m| m.total_chunks.is_some_and(|t| t <= 1))
                {
                    return;
                }
            }

            // 2. Dynamically advance across chunks 1.. until total_chunks is reached or stream ends
            stream_chunks_from_idx(
                tx,
                cache_clone,
                upstreams,
                target_pool,
                host,
                url_key,
                next_hop,
                meta_for_task,
                1,
                t1_epoch,
                t1_purge_seq,
            )
            .await;
        };
        if direct_only {
            Box::pin(nozdormu_edge_upstream::with_mesh_direct_only(work)).await;
        } else {
            work.await;
        }
    });

    let mut resp = build_response_from_meta(meta, BoxBody::boxed(ChannelBody::new(rx)));
    if let Some(len) = meta.content_length
        && let Ok(val) = HeaderValue::from_str(&len.to_string())
    {
        resp.headers_mut().insert(CONTENT_LENGTH, val);
    }
    resp.headers_mut()
        .insert(ACCEPT_RANGES, HeaderValue::from_static("bytes"));
    inject_xcache(&mut resp, status_label);
    resp
}

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
async fn stream_chunks_from_idx(
    tx: tokio::sync::mpsc::Sender<Result<Frame<Bytes>, UpstreamError>>,
    cache_clone: Arc<CacheEngine>,
    upstreams: Arc<UpstreamPoolManager>,
    target_pool: UpstreamPoolId,
    host: String,
    url_key: String,
    next_hop: Option<u32>,
    meta_for_task: Arc<ObjectMeta>,
    start_idx: u32,
    t1_epoch: u64,
    t1_purge_seq: u64,
) {
    let cache_key = meta_for_task.cache_key;
    let chunk_size = usize::try_from(meta_for_task.chunk_size.max(1)).unwrap_or(1_048_576);
    let mut idx = start_idx;
    let mut already_sent_in_chunk = 0usize;
    loop {
        let latest_meta = cache_clone
            .lookup_meta(&cache_key)
            .unwrap_or_else(|| (*meta_for_task).clone());
        if !same_fill(&latest_meta, &meta_for_task) {
            let _ = tx.send(Err(invalid_range())).await;
            return;
        }
        if let Some(total) = latest_meta.total_chunks
            && idx >= total
        {
            break;
        }

        let ck = ChunkKey::new(cache_key, idx);
        if latest_meta.has_chunk(idx)
            && let Some(chunk_bytes) = cache_clone.get_chunk(&ck)
        {
            let full_len = chunk_bytes.len();
            let is_last_partial = latest_meta.total_chunks.is_none() && full_len < chunk_size;
            if already_sent_in_chunk < full_len {
                let to_send = if already_sent_in_chunk > 0 {
                    chunk_bytes.slice(already_sent_in_chunk..)
                } else {
                    chunk_bytes
                };
                if tx.send(Ok(Frame::data(to_send))).await.is_err() {
                    return;
                }
            }
            if is_last_partial {
                break;
            }
            idx += 1;
            already_sent_in_chunk = 0;
            continue;
        }

        match cache_clone.acquire_chunk_lock(
            ck,
            t1_epoch,
            t1_purge_seq,
            &meta_for_task.site_id,
            &meta_for_task.url_key,
        ) {
            LockOutcome::Wait(mut chunk_watcher) => match chunk_watcher.wait_headers().await {
                HeaderWaitOutcome::Ready(filling) => {
                    if !same_fill(&filling, &meta_for_task) {
                        let _ = tx.send(Err(invalid_range())).await;
                        return;
                    }
                    let mut chunk_offset = 0usize;
                    let mut saw_eof = false;
                    while let FrameBatch::Frames { frames, eof } = chunk_watcher.next_frames().await
                    {
                        for f in frames {
                            let flen = f.len();
                            if chunk_offset + flen <= already_sent_in_chunk {
                                chunk_offset += flen;
                                continue;
                            }
                            let slice = if chunk_offset < already_sent_in_chunk {
                                let skip = already_sent_in_chunk - chunk_offset;
                                f.slice(skip..)
                            } else {
                                f
                            };
                            chunk_offset += flen;
                            already_sent_in_chunk = chunk_offset;
                            if tx.send(Ok(Frame::data(slice))).await.is_err() {
                                return;
                            }
                        }
                        if eof {
                            saw_eof = true;
                            break;
                        }
                    }
                    if saw_eof {
                        let refreshed = cache_clone.lookup_meta(&cache_key).unwrap_or(latest_meta);
                        if refreshed.total_chunks.is_some_and(|t| idx + 1 >= t)
                            || (refreshed.total_chunks.is_none() && chunk_offset < chunk_size)
                        {
                            break;
                        }
                        idx += 1;
                        already_sent_in_chunk = 0;
                    }
                }
                HeaderWaitOutcome::Dangling => {}
                HeaderWaitOutcome::UncacheableBypass | HeaderWaitOutcome::Failed => {
                    let _ = tx.send(Err(UpstreamError::PoolNotFound(target_pool))).await;
                    return;
                }
            },
            LockOutcome::Write(permit) => {
                let refreshed = cache_clone.lookup_meta(&cache_key).unwrap_or(latest_meta);
                if !same_fill(&refreshed, &meta_for_task) {
                    let _ = tx.send(Err(invalid_range())).await;
                    return;
                }
                if refreshed.total_chunks.is_some_and(|t| idx >= t) {
                    permit.finish(Some(Arc::new(refreshed)));
                    break;
                }
                if refreshed.has_chunk(idx)
                    && let Some(existing) = cache_clone.get_chunk(&ck)
                {
                    permit.push_frame(existing.clone());
                    permit.finish(Some(Arc::new(refreshed.clone())));
                    let full_len = existing.len();
                    let is_last_partial = refreshed.total_chunks.is_none() && full_len < chunk_size;
                    if already_sent_in_chunk < full_len {
                        let to_send = if already_sent_in_chunk > 0 {
                            existing.slice(already_sent_in_chunk..)
                        } else {
                            existing
                        };
                        if tx.send(Ok(Frame::data(to_send))).await.is_err() {
                            return;
                        }
                    }
                    if is_last_partial {
                        break;
                    }
                    idx += 1;
                    already_sent_in_chunk = 0;
                    continue;
                }

                match fetch_chunk_with_permit(
                    &upstreams,
                    &cache_clone,
                    &target_pool,
                    &host,
                    &url_key,
                    next_hop,
                    &refreshed,
                    idx,
                    permit,
                )
                .await
                {
                    Ok(Some(chunk_bytes)) => {
                        let full_len = chunk_bytes.len();
                        let is_last_partial =
                            refreshed.total_chunks.is_none() && full_len < chunk_size;
                        if already_sent_in_chunk < full_len {
                            let to_send = if already_sent_in_chunk > 0 {
                                chunk_bytes.slice(already_sent_in_chunk..)
                            } else {
                                chunk_bytes
                            };
                            if !to_send.is_empty()
                                && tx.send(Ok(Frame::data(to_send))).await.is_err()
                            {
                                return;
                            }
                        }
                        if is_last_partial {
                            break;
                        }
                        idx += 1;
                        already_sent_in_chunk = 0;
                    }
                    Ok(None) => break,
                    Err(err) => {
                        let _ = tx.send(Err(err)).await;
                        return;
                    }
                }
            }
        }
    }
}

async fn forward_bypass(
    pipeline: &ProxyPipeline,
    ctx: &mut PipelineContext<'_>,
    mut req: Request<BoxBody>,
    target_pool: &UpstreamPoolId,
    next_hop: Option<u32>,
    mark_xcache: bool,
) -> Response<BoxBody> {
    prepare_outbound_request(&mut req, ctx, next_hop);
    if let Some(mut resp) = run_waf_phase2(ctx, &mut req).await {
        if mark_xcache {
            inject_xcache(&mut resp, CacheStatus::Bypass);
        }
        return resp;
    }
    if let Some(hooks) = pipeline.hooks()
        && let Some(mut resp) = hooks.on_upstream_send(ctx, &mut req).await
    {
        if mark_xcache {
            inject_xcache(&mut resp, CacheStatus::Bypass);
        }
        return resp;
    }
    let send_opts = SendOptions {
        force_h1: false,
        connect_timeout: None,
    };
    let upstream_res = match pipeline
        .upstreams()
        .send_request_with_host(target_pool, &ctx.host, req, send_opts)
        .await
    {
        Ok(res) => res,
        Err(err) => {
            ctx.upstream_error = true;
            return plain_error(map_upstream_error(&err), &err.to_string());
        }
    };
    let mut resp = upstream_res.response;
    clean_hop_by_hop_headers(resp.headers_mut(), false);
    if let Some(blocked) = run_waf_phase3_and_4(ctx, &mut resp).await {
        return blocked;
    }
    if mark_xcache {
        inject_xcache(&mut resp, CacheStatus::Bypass);
    }
    resp
}

fn prepare_outbound_request(
    req: &mut Request<BoxBody>,
    ctx: &PipelineContext<'_>,
    next_hop: Option<u32>,
) {
    let req_version = req.version();
    clean_hop_by_hop_headers(req.headers_mut(), false);
    apply_forwarding_headers(
        req.headers_mut(),
        ctx.conn.client_addr.ip(),
        ctx.conn.is_tls,
        (!ctx.host.is_empty()).then_some(ctx.host.as_str()),
        req_version,
    );
    if let Some(hop) = next_hop
        && let Ok(val) = HeaderValue::from_str(&hop.to_string())
    {
        req.headers_mut().insert(SHIELD_HOP_HEADER, val);
    }
    normalize_outbound_uri_in_place(req);
    if req.version() == http::Version::HTTP_3 {
        *req.version_mut() = http::Version::HTTP_11;
    }
}

fn attach_conditional_headers(headers: &mut HeaderMap, meta: &ObjectMeta) {
    if let Some(etag) = &meta.etag
        && let Ok(val) = HeaderValue::from_str(etag)
    {
        headers.insert(IF_NONE_MATCH, val);
    }
    if let Some(lm) = &meta.last_modified
        && let Ok(val) = HeaderValue::from_str(lm)
    {
        headers.insert(IF_MODIFIED_SINCE, val);
    }
}

fn store_full_bytes_into_cache(
    cache: &CacheEngine,
    meta: &mut ObjectMeta,
    bytes: &Bytes,
    req_epoch: u64,
) {
    let cs = usize::try_from(meta.chunk_size.max(1)).unwrap_or(1_048_576);
    let total_len = u64::try_from(bytes.len()).unwrap_or(0);
    meta.content_length = Some(total_len);
    meta.cache_epoch = req_epoch;
    if bytes.is_empty() {
        meta.total_chunks = Some(0);
        let _ = cache.put_meta_for_epoch(meta.clone(), req_epoch);
        return;
    }
    let mut offset = 0usize;
    let mut idx = 0u32;
    while offset < bytes.len() {
        let end = (offset + cs).min(bytes.len());
        let slice = bytes.slice(offset..end);
        if !cache.put_chunk_for_epoch(ChunkKey::new(meta.cache_key, idx), slice, req_epoch, meta) {
            return;
        }
        meta.mark_chunk(idx);
        offset = end;
        idx += 1;
    }
    meta.total_chunks = Some(idx);
    let _ = cache.put_meta_for_epoch(meta.clone(), req_epoch);
}

fn build_response_from_meta(meta: &ObjectMeta, body: BoxBody) -> Response<BoxBody> {
    let status = StatusCode::from_u16(meta.status).unwrap_or(StatusCode::OK);
    let mut builder = Response::builder().status(status);
    for (name, value) in &meta.headers {
        if let (Ok(hn), Ok(hv)) = (
            HeaderName::from_bytes(name.as_bytes()),
            HeaderValue::from_str(value),
        ) {
            builder = builder.header(hn, hv);
        }
    }
    builder
        .body(body)
        .unwrap_or_else(|_| Response::new(empty_body()))
}

fn clone_empty_request(req: &Request<BoxBody>) -> Request<BoxBody> {
    let mut builder = Request::builder()
        .method(req.method().clone())
        .uri(req.uri().clone())
        .version(req.version());
    for (k, v) in req.headers() {
        builder = builder.header(k, v);
    }
    builder
        .body(empty_body())
        .unwrap_or_else(|_| Request::new(empty_body()))
}

fn clone_request_with_body(req: &mut Request<BoxBody>) -> Request<BoxBody> {
    let body = std::mem::replace(req.body_mut(), empty_body());
    let mut builder = Request::builder()
        .method(req.method().clone())
        .uri(req.uri().clone())
        .version(req.version());
    for (k, v) in req.headers() {
        builder = builder.header(k, v);
    }
    builder
        .body(body)
        .unwrap_or_else(|_| Request::new(empty_body()))
}

pub(crate) fn inject_xcache(resp: &mut Response<BoxBody>, status: CacheStatus) {
    if let Ok(name) = HeaderName::from_bytes(X_CACHE_HEADER.as_bytes()) {
        resp.headers_mut()
            .insert(name, HeaderValue::from_static(status.as_str()));
    }
}

fn map_upstream_error(err: &UpstreamError) -> StatusCode {
    match err {
        UpstreamError::NoHealthyEndpoints(_) | UpstreamError::PoolNotFound(_) => {
            StatusCode::SERVICE_UNAVAILABLE
        }
        UpstreamError::Timeout => StatusCode::GATEWAY_TIMEOUT,
        _ => StatusCode::BAD_GATEWAY,
    }
}

fn plain_error(status: StatusCode, msg: &str) -> Response<BoxBody> {
    Response::builder()
        .status(status)
        .header(http::header::CONTENT_TYPE, "text/plain; charset=utf-8")
        .body(full_body(msg.to_owned()))
        .unwrap_or_else(|_| Response::new(empty_body()))
}

struct ChannelBody {
    rx: tokio::sync::mpsc::Receiver<Result<Frame<Bytes>, UpstreamError>>,
}

impl ChannelBody {
    const fn new(rx: tokio::sync::mpsc::Receiver<Result<Frame<Bytes>, UpstreamError>>) -> Self {
        Self { rx }
    }
}

impl Body for ChannelBody {
    type Data = Bytes;
    type Error = UpstreamError;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        self.rx.poll_recv(cx)
    }
}

/// Streaming leader response body that forwards frames immediately while filling `1 MiB` chunks
/// into [`CacheEngine`] and releasing per-chunk [`WritePermit`]s (`Dangling` self-healing on
/// premature drop/error).
struct CacheFillBody {
    inner: BoxBody,
    cache: Arc<CacheEngine>,
    meta: ObjectMeta,
    req_epoch: u64,
    req_purge_seq: u64,
    active_permit: Option<WritePermit>,
    chunk_buf: BytesMut,
    chunk_idx: u32,
    total_bytes: u64,
    max_object_bytes: u64,
    exceeded_limit: bool,
    finished: bool,
}

impl CacheFillBody {
    fn new(
        inner: BoxBody,
        cache: Arc<CacheEngine>,
        meta: ObjectMeta,
        req_epoch: u64,
        req_purge_seq: u64,
        chunk0_permit: WritePermit,
        max_object_bytes: u64,
    ) -> Self {
        let cs = usize::try_from(meta.chunk_size.max(1)).unwrap_or(1_048_576);
        Self {
            inner,
            cache,
            meta,
            req_epoch,
            req_purge_seq,
            active_permit: Some(chunk0_permit),
            chunk_buf: BytesMut::with_capacity(cs.min(64 * 1024)),
            chunk_idx: 0,
            total_bytes: 0,
            max_object_bytes,
            exceeded_limit: false,
            finished: false,
        }
    }

    fn on_data_frame(&mut self, data: &Bytes) {
        if self.exceeded_limit {
            return;
        }
        let new_total = self
            .total_bytes
            .saturating_add(u64::try_from(data.len()).unwrap_or(u64::MAX));
        if new_total > self.max_object_bytes {
            self.exceeded_limit = true;
            if let Some(p) = self.active_permit.take() {
                p.abort_uncacheable();
            }
            self.chunk_buf.clear();
            return;
        }
        self.total_bytes = new_total;

        let cs = usize::try_from(self.meta.chunk_size.max(1)).unwrap_or(1_048_576);
        let mut remaining = data.as_ref();

        while !remaining.is_empty() {
            // If current chunk buffer is already full (from an earlier frame) and more bytes
            // arrive, flush current chunk and acquire next chunk's WritePermit BEFORE releasing
            // the previous chunk's permit so concurrent followers coalesce cleanly!
            if self.chunk_buf.len() >= cs {
                self.flush_full_chunk(cs, true);
            }
            if self.chunk_buf.is_empty()
                && self.active_permit.is_none()
                && self.chunk_idx > 0
                && let LockOutcome::Write(p) = self.cache.acquire_chunk_lock(
                    ChunkKey::new(self.meta.cache_key, self.chunk_idx),
                    self.req_epoch,
                    self.req_purge_seq,
                    &self.meta.site_id,
                    &self.meta.url_key,
                )
            {
                p.publish_headers(Arc::new(self.meta.clone()));
                self.active_permit = Some(p);
            }
            let space = cs - self.chunk_buf.len();
            let take = space.min(remaining.len());
            let slice = &remaining[..take];
            self.chunk_buf.extend_from_slice(slice);

            if let Some(p) = &self.active_permit {
                p.push_frame(Bytes::copy_from_slice(slice));
            }
            remaining = &remaining[take..];

            if self.chunk_buf.len() >= cs
                && let Some(expected_total) = self.meta.content_length
                && self.total_bytes >= expected_total
            {
                self.flush_full_chunk(cs, false);
            }
        }
    }

    fn flush_full_chunk(&mut self, cs: usize, acquire_next: bool) {
        let chunk_bytes = self.chunk_buf.split_to(cs).freeze();
        let ck = ChunkKey::new(self.meta.cache_key, self.chunk_idx);
        if !self.cache.put_chunk_for_t1(
            ck,
            chunk_bytes,
            self.req_epoch,
            Some(self.req_purge_seq),
            &self.meta,
        ) {
            self.exceeded_limit = true;
            if let Some(p) = self.active_permit.take() {
                p.fail();
            }
            self.chunk_buf.clear();
            return;
        }
        self.meta.mark_chunk(self.chunk_idx);
        let _ =
            self.cache
                .put_meta_for_t1(self.meta.clone(), self.req_epoch, Some(self.req_purge_seq));
        let prev_permit = self.active_permit.take();
        self.chunk_idx += 1;
        if acquire_next
            && let LockOutcome::Write(next_p) = self.cache.acquire_chunk_lock(
                ChunkKey::new(self.meta.cache_key, self.chunk_idx),
                self.req_epoch,
                self.req_purge_seq,
                &self.meta.site_id,
                &self.meta.url_key,
            )
        {
            next_p.publish_headers(Arc::new(self.meta.clone()));
            self.active_permit = Some(next_p);
        }
        if let Some(p) = prev_permit {
            p.finish(Some(Arc::new(self.meta.clone())));
        }
    }

    fn on_eof(&mut self) {
        if self.finished {
            return;
        }
        self.finished = true;
        if self.exceeded_limit {
            return;
        }
        let cs = usize::try_from(self.meta.chunk_size.max(1)).unwrap_or(1_048_576);
        while self.chunk_buf.len() >= cs {
            self.flush_full_chunk(cs, false);
            if self.exceeded_limit {
                return;
            }
        }
        if !self.chunk_buf.is_empty() {
            let final_bytes = self.chunk_buf.split().freeze();
            let ck = ChunkKey::new(self.meta.cache_key, self.chunk_idx);
            if !self.cache.put_chunk_for_t1(
                ck,
                final_bytes,
                self.req_epoch,
                Some(self.req_purge_seq),
                &self.meta,
            ) {
                if let Some(p) = self.active_permit.take() {
                    p.fail();
                }
                return;
            }
            self.meta.mark_chunk(self.chunk_idx);
            self.chunk_idx += 1;
        }
        self.meta.content_length = Some(self.total_bytes);
        self.meta.total_chunks = Some(if self.total_bytes == 0 {
            0
        } else {
            self.chunk_idx
        });
        if !self
            .cache
            .put_meta_for_t1(self.meta.clone(), self.req_epoch, Some(self.req_purge_seq))
        {
            if let Some(p) = self.active_permit.take() {
                p.fail();
            }
            return;
        }
        if let Some(p) = self.active_permit.take() {
            p.finish(Some(Arc::new(self.meta.clone())));
        }
    }
}

impl Body for CacheFillBody {
    type Data = Bytes;
    type Error = UpstreamError;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        let poll = Pin::new(&mut self.inner).poll_frame(cx);
        match &poll {
            Poll::Ready(Some(Ok(frame))) => {
                if let Some(data) = frame.data_ref() {
                    self.on_data_frame(data);
                }
                if self.inner.is_end_stream() {
                    self.on_eof();
                }
            }
            Poll::Ready(None) => {
                self.on_eof();
            }
            Poll::Ready(Some(Err(_))) => {
                self.finished = true;
                if let Some(p) = self.active_permit.take() {
                    p.fail();
                }
            }
            Poll::Pending => {}
        }
        poll
    }

    fn is_end_stream(&self) -> bool {
        self.finished
    }

    fn size_hint(&self) -> SizeHint {
        self.inner.size_hint()
    }
}
