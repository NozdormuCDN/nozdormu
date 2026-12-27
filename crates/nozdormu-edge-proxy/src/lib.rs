#![forbid(unsafe_code)]
//! Protocol-agnostic HTTP proxy pipeline and TCP H1/H2 ingress server for `nozdormu-edge`.
//!
//! [`ProxyPipeline`] handles:
//! 1. ACME HTTP-01 challenge responses (`/.well-known/acme-challenge/<token>`) with optional
//!    control-plane fallback.
//! 2. Site resolution (exact hostname and single-label wildcard).
//! 3. Pluggable [`ProxyHooks`] extension stages (used by Milestones 2 & 3 for Caching, Rules,
//!    Compression, and WAF without modifying Stage 1 interfaces).
//! 4. Origin Shield routing with `x-nozdormu-shield-hop` loop prevention and self-endpoint bypass.
//! 5. Hop-by-hop header cleanup, `Via` / `X-Forwarded-*` headers, and WebSocket `Upgrade`
//!    bidirectional byte tunneling.
//! 6. Streaming forwarding via [`UpstreamPoolManager`](nozdormu_edge_upstream::UpstreamPoolManager).

mod body_spool;
mod cache_fsm;
mod compression;
mod direct_ingress_h1;
mod filters;
mod gateway_router;
mod headers;
mod hooks;
mod pipeline;
mod server;
mod site_table;
mod trace;
mod waf_hook;

pub use body_spool::{
    DEFAULT_MAX_CONCURRENT_SPOOLS, DEFAULT_MAX_TOTAL_SPOOL_BYTES,
    DEFAULT_WAF_IN_MEMORY_LIMIT_BYTES, DEFAULT_WAF_SPOOL_DIR, WafOverflowMode, WafSpoolConfig,
    WafSpoolGovernor,
};
#[doc(hidden)]
pub use direct_ingress_h1::fuzz_direct_ingress_h1_parsers;

pub use filters::{
    FilterOutcome, apply_request_filters, apply_response_filters, is_method_idempotent,
    select_weighted_backend,
};
pub use gateway_router::{
    CompiledRoute, FastRouteMatch, FullRouteMatch, GatewayRouter, PathMatchRank, RoutePrecedenceKey,
};
pub use hooks::{
    BoxFuture, HookDecision, Http01FallbackClient, NoopProxyHooks, PipelineContext, ProxyHooks,
    ProxyTelemetry, RequestOutcomeKind, RequestTelemetryEvent,
};
pub use nozdormu_edge_upstream::{
    H2WindowTuning, IngressTransportTuning, TcpTransportTuning, apply_tcp_tuning,
};
pub use pipeline::{ConnContext, IngressProtocol, ProxyPipeline, SHIELD_HOP_HEADER};
pub use server::{
    ServerDrainConfig, serve_accepted_tls_stream, serve_accepted_tls_stream_with_tuning,
    serve_http_listener, serve_http_listener_with_tuning, serve_http_stream,
    serve_http_stream_with_tuning, serve_https_listener, serve_https_listener_with_tuning,
    serve_https_stream, serve_https_stream_with_tuning,
};
pub use site_table::SiteTable;
pub use trace::{TRACEPARENT, parse_traceparent, propagate_traceparent};
