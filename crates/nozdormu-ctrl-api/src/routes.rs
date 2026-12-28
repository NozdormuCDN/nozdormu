//! HTTP route handlers and RBAC enforcement for [`CtrlApiServer`](crate::CtrlApiServer).

use std::collections::HashSet;
use std::net::IpAddr;
use std::sync::Arc;
use std::sync::atomic::Ordering;

use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair as _};
use axum::Json;
use axum::body::Bytes;
use axum::extract::{Path, Query, Request, State};
use axum::http::HeaderMap;
use axum::middleware::{self, Next};
use axum::response::Response;
use axum::routing::{delete, get, post};
use axum::{Router, response::IntoResponse};
use lers::proto::{ChallengeType, SubjectId};
use nozdormu_ctrl_acme::parse_key_algorithm;
use nozdormu_ctrl_hub::StoredWafAuditEvent;
use nozdormu_ctrl_store::{SecretAad, bytes_to_hex, now_unix_ms, random_bytes, sha256_bytes};
use nozdormu_proto::{
    ApiTokenDto, ApiTokenRole, CertId, DnsRecordConfig, DnsRecordData, DnsRecordId, DnsZoneConfig,
    DnsZoneId, DnssecKeyMaterial, EncryptedOriginMtls, GeoOverrideRule, GslbHealthSnapshot,
    GslbPoolConfig, GslbPoolId, NodeId, PrefetchRequest, PurgeRequest, SecretText, SiteConfig,
    SiteId, TenantConfig, TenantId, UpstreamPoolConfig, UpstreamPoolId, UrlAuthConfig,
    WafProfileConfig, WafProfileId, canonicalize_origin,
};
use url::Url;

use crate::auth::AuthContext;
use crate::dto::{
    CertMutationResponse, CertSummaryDto, CreateJoinTokenRequest, CreateJoinTokenResponse,
    CreateTokenRequest, CreateTokenResponse, DeleteResponse, DeleteRevisionResponse,
    DnsRecordUpsertRequest, DnsZoneUpsertRequest, DnssecDsRecordDto, EnableDnssecRequest,
    EnableDnssecResponse, GeoOverrideUpsertRequest, GslbPoolUpsertRequest, HealthResponse,
    IssueCertRequest, MetricsQuery, MetricsSummaryResponse, PrefetchApiRequest,
    PrefetchApiResponse, PurgeApiRequest, PurgeApiResponse, RenewNodeCertResponse, SiteResponse,
    SiteUpsertRequest, TenantFilterQuery, UploadCertRequest, UpsertRevisionResponse,
    UpsertTenantRequest, UpstreamPoolResponse, UpstreamPoolUpsertRequest, WafAuditEventDto,
    WafAuditQuery, WafProfileUpsertRequest, ZoneDnssecDsResponse,
};
use crate::error::ApiError;
use crate::server::CtrlApiState;

pub(crate) fn build_router(state: Arc<CtrlApiState>) -> Router {
    Router::new()
        .route("/healthz", get(healthz))
        .route("/api/v1/tenants", get(list_tenants).post(upsert_tenant))
        .route(
            "/api/v1/tenants/{id}",
            get(get_tenant).delete(delete_tenant),
        )
        .route("/api/v1/tokens", get(list_tokens).post(create_token))
        .route("/api/v1/tokens/{id}", delete(revoke_token))
        .route("/api/v1/sites", get(list_sites).post(upsert_site))
        .route("/api/v1/sites/{id}", get(get_site).delete(delete_site))
        .route(
            "/api/v1/upstreams",
            get(list_upstreams).post(upsert_upstream),
        )
        .route(
            "/api/v1/upstreams/{id}",
            get(get_upstream).delete(delete_upstream),
        )
        .route(
            "/api/v1/waf-profiles",
            get(list_waf_profiles).post(upsert_waf_profile),
        )
        .route(
            "/api/v1/waf-profiles/{id}",
            get(get_waf_profile).delete(delete_waf_profile),
        )
        .route("/api/v1/certs", get(list_certs))
        .route("/api/v1/certs/issue", post(issue_cert))
        .route("/api/v1/certs/upload", post(upload_cert))
        .route("/api/v1/certs/{id}", delete(delete_cert))
        .route("/api/v1/purge", post(purge))
        .route("/api/v1/prefetch", post(prefetch))
        .route("/api/v1/nodes/join-tokens", post(create_join_token))
        .route("/api/v1/nodes", get(list_nodes))
        .route("/api/v1/nodes/{id}/renew-cert", post(renew_node_cert))
        .route("/api/v1/audit/waf", get(query_waf_audit))
        .route("/api/v1/metrics/summary", get(query_metrics_summary))
        .route(
            "/api/v1/dns/zones",
            get(list_dns_zones).post(upsert_dns_zone),
        )
        .route(
            "/api/v1/dns/zones/{id}",
            get(get_dns_zone).delete(delete_dns_zone),
        )
        .route(
            "/api/v1/dns/zones/{zone_id}/records",
            get(list_dns_records).post(upsert_dns_record),
        )
        .route(
            "/api/v1/dns/records/{id}",
            get(get_dns_record).delete(delete_dns_record),
        )
        .route(
            "/api/v1/dns/zones/{zone_id}/dnssec/enable",
            post(enable_zone_dnssec),
        )
        .route(
            "/api/v1/dns/zones/{zone_id}/dnssec/ds",
            get(get_zone_dnssec_ds),
        )
        .route(
            "/api/v1/gslb/pools",
            get(list_gslb_pools).post(upsert_gslb_pool),
        )
        .route(
            "/api/v1/gslb/pools/{id}",
            get(get_gslb_pool).delete(delete_gslb_pool),
        )
        .route("/api/v1/gslb/health", get(get_gslb_health))
        .route(
            "/api/v1/dns/geo-overrides",
            get(list_geo_overrides).post(upsert_geo_override),
        )
        .route(
            "/api/v1/dns/geo-overrides/{id}",
            delete(delete_geo_override),
        )
        .route("/api/v1/migration/status", get(get_migration_status))
        .route("/api/v1/migration/commit", post(commit_migration))
        .route("/api/v1/cache/compact-epoch", post(compact_cache_epoch))
        .route(
            "/obs/{session_id}",
            get(obs_sample).post(obs_start).delete(obs_stop),
        )
        .layer(middleware::from_fn_with_state(
            Arc::clone(&state),
            obs_request_middleware,
        ))
        .with_state(state)
}

async fn obs_request_middleware(
    State(state): State<Arc<CtrlApiState>>,
    req: Request,
    next: Next,
) -> Response {
    let is_obs = req.uri().path().starts_with("/obs/");
    if !is_obs {
        let depth = state
            .inflight_requests
            .fetch_add(1, Ordering::AcqRel)
            .saturating_add(1);
        state.obs.observe_all(&[
            ("queue_depth", depth),
            ("open_fds", nozdormu_proto::current_open_fds()),
        ]);
    }
    let resp = next.run(req).await;
    if !is_obs {
        let depth = state
            .inflight_requests
            .fetch_sub(1, Ordering::AcqRel)
            .saturating_sub(1);
        let metrics = ctrl_obs_metrics_with_depth(&state, depth).await;
        state.obs.observe_all(&metrics);
    }
    resp
}

#[derive(serde::Deserialize)]
struct CompactEpochRequest {
    #[serde(default)]
    keep_from_rev: Option<u64>,
    #[serde(default)]
    fence_unconfirmed: bool,
}

async fn get_migration_status(
    State(state): State<Arc<CtrlApiState>>,
    headers: HeaderMap,
) -> Result<impl IntoResponse, ApiError> {
    let auth = AuthContext::authenticate(&headers, state.hub.store().as_ref()).await?;
    auth.require_admin()?;
    let mig = state.hub.store().get_migration_state().await?;
    Ok(Json(mig))
}

async fn commit_migration(
    State(state): State<Arc<CtrlApiState>>,
    headers: HeaderMap,
) -> Result<impl IntoResponse, ApiError> {
    let auth = AuthContext::authenticate(&headers, state.hub.store().as_ref()).await?;
    auth.require_admin()?;
    let mig = state.hub.store().set_migration_committed(true).await?;
    state.hub.broadcast_cache_epoch_update().await?;
    Ok(Json(mig))
}

async fn compact_cache_epoch(
    State(state): State<Arc<CtrlApiState>>,
    headers: HeaderMap,
    Json(req): Json<CompactEpochRequest>,
) -> Result<impl IntoResponse, ApiError> {
    let auth = AuthContext::authenticate(&headers, state.hub.store().as_ref()).await?;
    auth.require_admin()?;
    let current = state.hub.store().current_revision().await?;
    let keep_from = nozdormu_proto::Revision::new(
        req.keep_from_rev
            .unwrap_or_else(|| current.as_u64().saturating_add(1)),
    );
    let (removed_purges, mig) = state
        .hub
        .store()
        .compact_purge_history_with_epoch_gate(keep_from, req.fence_unconfirmed)
        .await?;
    state.hub.broadcast_cache_epoch_update().await?;
    Ok(Json(serde_json::json!({
        "removed_purges": removed_purges,
        "migration_state": mig,
    })))
}

async fn ctrl_obs_metrics(state: &CtrlApiState) -> Vec<(&'static str, u64)> {
    let depth = state.inflight_requests.load(Ordering::Acquire);
    ctrl_obs_metrics_with_depth(state, depth).await
}

async fn ctrl_obs_metrics_with_depth(
    state: &CtrlApiState,
    queue_depth: u64,
) -> Vec<(&'static str, u64)> {
    let connected_edge = u64::try_from(state.hub.connected_nodes().await.len()).unwrap_or(u64::MAX);
    let edge_revision = state
        .hub
        .store()
        .current_revision()
        .await
        .map_or(0, nozdormu_proto::Revision::as_u64);
    let open_fds = nozdormu_proto::current_open_fds();
    vec![
        ("edge_revision", edge_revision),
        ("connected_edge_nodes", connected_edge),
        ("open_fds", open_fds),
        ("queue_depth", queue_depth),
    ]
}

async fn obs_start(
    State(state): State<Arc<CtrlApiState>>,
    Path(session_id): Path<String>,
) -> Result<impl IntoResponse, ApiError> {
    let metrics = ctrl_obs_metrics(&state).await;
    let snap = state.obs.start_session(&session_id, &metrics);
    Ok(Json(snap))
}

async fn obs_sample(
    State(state): State<Arc<CtrlApiState>>,
    Path(session_id): Path<String>,
) -> Result<impl IntoResponse, ApiError> {
    let metrics = ctrl_obs_metrics(&state).await;
    state.obs.observe_all(&metrics);
    let snap = state
        .obs
        .sample_session(&session_id, &metrics)
        .ok_or_else(|| {
            ApiError::NotFound(format!("observation session `{session_id}` not found"))
        })?;
    Ok(Json(snap))
}

async fn obs_stop(
    State(state): State<Arc<CtrlApiState>>,
    Path(session_id): Path<String>,
) -> Result<impl IntoResponse, ApiError> {
    let metrics = ctrl_obs_metrics(&state).await;
    let snap = state
        .obs
        .stop_session(&session_id, &metrics)
        .ok_or_else(|| {
            ApiError::NotFound(format!("observation session `{session_id}` not found"))
        })?;
    Ok(Json(snap))
}

async fn healthz(State(state): State<Arc<CtrlApiState>>) -> Result<impl IntoResponse, ApiError> {
    let revision = state.hub.store().current_revision().await?;
    Ok(Json(HealthResponse {
        status: "ok".to_owned(),
        revision,
    }))
}

// ── Tenants (Admin only) ─────────────────────────────────────────────────────

async fn list_tenants(
    State(state): State<Arc<CtrlApiState>>,
    headers: HeaderMap,
) -> Result<Json<Vec<TenantConfig>>, ApiError> {
    let auth = AuthContext::authenticate(&headers, state.hub.store().as_ref()).await?;
    auth.require_admin()?;
    let tenants = state.hub.store().list_tenants().await?;
    Ok(Json(tenants))
}

async fn upsert_tenant(
    State(state): State<Arc<CtrlApiState>>,
    headers: HeaderMap,
    Json(req): Json<UpsertTenantRequest>,
) -> Result<Json<TenantConfig>, ApiError> {
    let auth = AuthContext::authenticate(&headers, state.hub.store().as_ref()).await?;
    auth.require_admin()?;
    if req.id.is_empty() {
        return Err(ApiError::BadRequest(
            "tenant id must not be empty".to_owned(),
        ));
    }
    if req.name.trim().is_empty() {
        return Err(ApiError::BadRequest(
            "tenant name must not be empty".to_owned(),
        ));
    }
    if let Some(policy) = &req.certificates {
        nozdormu_ctrl_acme::validate_policy(policy)?;
    }
    let existing = state.hub.store().get_tenant(&req.id).await?;
    let tenant = TenantConfig {
        certificates: req.certificates,
        id: req.id,
        name: req.name,
        enabled: req.enabled,
        created_at_ms: existing.map_or_else(now_unix_ms, |t| t.created_at_ms),
    };
    state.hub.store().upsert_tenant(tenant.clone()).await?;
    Ok(Json(tenant))
}

async fn get_tenant(
    State(state): State<Arc<CtrlApiState>>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<Json<TenantConfig>, ApiError> {
    let auth = AuthContext::authenticate(&headers, state.hub.store().as_ref()).await?;
    auth.require_admin()?;
    let tid = TenantId::new(id);
    let tenant = state
        .hub
        .store()
        .get_tenant(&tid)
        .await?
        .ok_or_else(|| ApiError::NotFound(format!("tenant `{tid}` not found")))?;
    Ok(Json(tenant))
}

async fn delete_tenant(
    State(state): State<Arc<CtrlApiState>>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<Json<DeleteResponse>, ApiError> {
    let auth = AuthContext::authenticate(&headers, state.hub.store().as_ref()).await?;
    auth.require_admin()?;
    let deleted = state.hub.store().delete_tenant(&TenantId::new(&id)).await?;
    if !deleted {
        return Err(ApiError::NotFound(format!("tenant `{id}` not found")));
    }
    Ok(Json(DeleteResponse { deleted: true, id }))
}

// ── RBAC API Tokens (Admin only) ─────────────────────────────────────────────

async fn list_tokens(
    State(state): State<Arc<CtrlApiState>>,
    headers: HeaderMap,
    Query(query): Query<TenantFilterQuery>,
) -> Result<Json<Vec<ApiTokenDto>>, ApiError> {
    let auth = AuthContext::authenticate(&headers, state.hub.store().as_ref()).await?;
    auth.require_admin()?;
    let tokens = state
        .hub
        .store()
        .list_tokens(query.tenant_id.as_ref())
        .await?;
    Ok(Json(tokens))
}

async fn create_token(
    State(state): State<Arc<CtrlApiState>>,
    headers: HeaderMap,
    Json(req): Json<CreateTokenRequest>,
) -> Result<Json<CreateTokenResponse>, ApiError> {
    let auth = AuthContext::authenticate(&headers, state.hub.store().as_ref()).await?;
    auth.require_admin()?;
    if req.name.trim().is_empty() {
        return Err(ApiError::BadRequest(
            "token name must not be empty".to_owned(),
        ));
    }
    if req.role == ApiTokenRole::TenantOperator
        && req.tenant_id.as_ref().is_none_or(TenantId::is_empty)
    {
        return Err(ApiError::BadRequest(
            "TenantOperator token requires a non-empty tenant_id".to_owned(),
        ));
    }

    let now_ms = now_unix_ms();
    let token_id = format!("tok_{}", bytes_to_hex(&random_bytes::<12>()?));
    let raw_secret = format!("noz_api_{}", bytes_to_hex(&random_bytes::<24>()?));
    let token_sha256 = sha256_bytes(raw_secret.as_bytes());
    let expires_at_ms = req
        .ttl_secs
        .map(|ttl| now_ms.saturating_add(ttl.saturating_mul(1000)));

    let dto = ApiTokenDto {
        id: token_id,
        name: req.name,
        role: req.role,
        tenant_id: req.tenant_id,
        created_at_ms: now_ms,
        expires_at_ms,
    };
    let saved = state.hub.store().create_token(dto, token_sha256).await?;
    Ok(Json(CreateTokenResponse {
        token: saved,
        raw_token: SecretText::new(raw_secret),
    }))
}

async fn revoke_token(
    State(state): State<Arc<CtrlApiState>>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<Json<DeleteResponse>, ApiError> {
    let auth = AuthContext::authenticate(&headers, state.hub.store().as_ref()).await?;
    auth.require_admin()?;
    let revoked = state.hub.store().revoke_token(&id).await?;
    if !revoked {
        return Err(ApiError::NotFound(format!("token `{id}` not found")));
    }
    Ok(Json(DeleteResponse { deleted: true, id }))
}

// ── Sites ────────────────────────────────────────────────────────────────────

async fn list_sites(
    State(state): State<Arc<CtrlApiState>>,
    headers: HeaderMap,
    Query(query): Query<TenantFilterQuery>,
) -> Result<Json<Vec<SiteResponse>>, ApiError> {
    let auth = AuthContext::authenticate(&headers, state.hub.store().as_ref()).await?;
    let filter = auth.resolve_read_tenant_filter(query.tenant_id.as_ref())?;
    let sites = state.hub.store().list_sites(filter.as_ref()).await?;
    Ok(Json(sites.iter().map(SiteResponse::from).collect()))
}

async fn get_site(
    State(state): State<Arc<CtrlApiState>>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<Json<SiteResponse>, ApiError> {
    let auth = AuthContext::authenticate(&headers, state.hub.store().as_ref()).await?;
    let sid = SiteId::new(&id);
    let site = state
        .hub
        .store()
        .get_site(&sid)
        .await?
        .ok_or_else(|| ApiError::NotFound(format!("site `{id}` not found")))?;
    auth.require_read_entity_tenant(Some(&site.tenant_id))?;
    Ok(Json(SiteResponse::from(&site)))
}

async fn upsert_site(
    State(state): State<Arc<CtrlApiState>>,
    headers: HeaderMap,
    Json(req): Json<SiteUpsertRequest>,
) -> Result<Json<UpsertRevisionResponse<SiteResponse>>, ApiError> {
    let auth = AuthContext::authenticate(&headers, state.hub.store().as_ref()).await?;
    if req.id.is_empty() {
        return Err(ApiError::BadRequest("site id must not be empty".to_owned()));
    }
    if req.upstream_pool.is_empty() {
        return Err(ApiError::BadRequest(
            "upstream_pool must not be empty".to_owned(),
        ));
    }
    let tenant_id = auth.resolve_write_tenant(req.tenant_id.as_ref())?;
    if let Some(existing) = state.hub.store().get_site(&req.id).await? {
        auth.require_existing_write_tenant(Some(&existing.tenant_id))?;
        if existing.tenant_id != tenant_id {
            return Err(ApiError::Forbidden(
                "cannot reassign existing site to a different tenant".to_owned(),
            ));
        }
    }

    let url_auth = match req.url_auth {
        Some(input) => {
            let aad = SecretAad::site_url_auth(tenant_id.as_str(), req.id.as_str());
            let encrypted_secret = state.hub.cipher().seal_text(aad, &input.secret)?;
            Some(UrlAuthConfig {
                secret_id: input.secret_id,
                encrypted_secret,
                ttl_secs: input.ttl_secs,
                param_name: input.param_name,
                sign_mode: input.sign_mode,
            })
        }
        None => None,
    };

    let site = SiteConfig {
        automatic_https: std::collections::BTreeMap::new(),
        id: req.id,
        tenant_id,
        hosts: req.hosts,
        upstream_pool: req.upstream_pool,
        origin_shield: req.origin_shield,
        cache_policy: req.cache_policy,
        rules: req.rules,
        acl: req.acl,
        rate_limit: req.rate_limit,
        url_auth,
        compression: req.compression,
        waf: req.waf,
        h3_alt_svc: req.h3_alt_svc,
    };

    let revision = state.hub.store().upsert_site(site.clone()).await?;
    state.hub.notify_revision();

    Ok(Json(UpsertRevisionResponse {
        revision,
        item: SiteResponse::from(&site),
    }))
}

async fn delete_site(
    State(state): State<Arc<CtrlApiState>>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<Json<DeleteRevisionResponse>, ApiError> {
    let auth = AuthContext::authenticate(&headers, state.hub.store().as_ref()).await?;
    let sid = SiteId::new(&id);
    let existing = state
        .hub
        .store()
        .get_site(&sid)
        .await?
        .ok_or_else(|| ApiError::NotFound(format!("site `{id}` not found")))?;
    auth.require_existing_write_tenant(Some(&existing.tenant_id))?;

    let revision = state.hub.store().delete_site(&sid).await?;
    let Some(rev) = revision else {
        return Err(ApiError::NotFound(format!("site `{id}` not found")));
    };
    state.hub.notify_revision();
    Ok(Json(DeleteRevisionResponse {
        deleted: true,
        id,
        revision: Some(rev),
    }))
}

// ── Upstream Pools ───────────────────────────────────────────────────────────

async fn list_upstreams(
    State(state): State<Arc<CtrlApiState>>,
    headers: HeaderMap,
    Query(query): Query<TenantFilterQuery>,
) -> Result<Json<Vec<UpstreamPoolResponse>>, ApiError> {
    let auth = AuthContext::authenticate(&headers, state.hub.store().as_ref()).await?;
    let filter = auth.resolve_read_tenant_filter(query.tenant_id.as_ref())?;
    let pools = state
        .hub
        .store()
        .list_upstream_pools(filter.as_ref())
        .await?;
    Ok(Json(pools.iter().map(UpstreamPoolResponse::from).collect()))
}

async fn get_upstream(
    State(state): State<Arc<CtrlApiState>>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<Json<UpstreamPoolResponse>, ApiError> {
    let auth = AuthContext::authenticate(&headers, state.hub.store().as_ref()).await?;
    let pid = UpstreamPoolId::new(&id);
    let pool = state
        .hub
        .store()
        .get_upstream_pool(&pid)
        .await?
        .ok_or_else(|| ApiError::NotFound(format!("upstream pool `{id}` not found")))?;
    auth.require_read_entity_tenant(Some(&pool.tenant_id))?;
    Ok(Json(UpstreamPoolResponse::from(&pool)))
}

async fn upsert_upstream(
    State(state): State<Arc<CtrlApiState>>,
    headers: HeaderMap,
    Json(req): Json<UpstreamPoolUpsertRequest>,
) -> Result<Json<UpsertRevisionResponse<UpstreamPoolResponse>>, ApiError> {
    let auth = AuthContext::authenticate(&headers, state.hub.store().as_ref()).await?;
    if req.id.is_empty() {
        return Err(ApiError::BadRequest(
            "upstream pool id must not be empty".to_owned(),
        ));
    }
    let tenant_id = auth.resolve_write_tenant(req.tenant_id.as_ref())?;
    if let Some(existing) = state.hub.store().get_upstream_pool(&req.id).await? {
        auth.require_existing_write_tenant(Some(&existing.tenant_id))?;
        if existing.tenant_id != tenant_id {
            return Err(ApiError::Forbidden(
                "cannot reassign existing upstream pool to a different tenant".to_owned(),
            ));
        }
    }

    let origin_mtls = match req.origin_mtls {
        Some(mtls) => {
            let aad = SecretAad::upstream_origin_mtls(tenant_id.as_str(), req.id.as_str());
            let encrypted_client_key = state.hub.cipher().seal_text(aad, &mtls.client_key_pem)?;
            Some(EncryptedOriginMtls {
                client_cert_pem: mtls.client_cert_pem,
                encrypted_client_key,
                ca_pem: mtls.ca_pem,
            })
        }
        None => None,
    };

    let pool = UpstreamPoolConfig {
        id: req.id,
        tenant_id,
        endpoints: req.endpoints,
        lb_policy: req.lb_policy,
        health_check: req.health_check,
        origin_sni: req.origin_sni,
        origin_mtls,
        pqc_strict: req.pqc_strict,
    };
    let revision = state.hub.store().upsert_upstream_pool(pool.clone()).await?;
    state.hub.notify_revision();

    Ok(Json(UpsertRevisionResponse {
        revision,
        item: UpstreamPoolResponse::from(&pool),
    }))
}

async fn delete_upstream(
    State(state): State<Arc<CtrlApiState>>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<Json<DeleteRevisionResponse>, ApiError> {
    let auth = AuthContext::authenticate(&headers, state.hub.store().as_ref()).await?;
    let pid = UpstreamPoolId::new(&id);
    let existing = state
        .hub
        .store()
        .get_upstream_pool(&pid)
        .await?
        .ok_or_else(|| ApiError::NotFound(format!("upstream pool `{id}` not found")))?;
    auth.require_existing_write_tenant(Some(&existing.tenant_id))?;

    let revision = state.hub.store().delete_upstream_pool(&pid).await?;
    let Some(rev) = revision else {
        return Err(ApiError::NotFound(format!(
            "upstream pool `{id}` not found"
        )));
    };
    state.hub.notify_revision();
    Ok(Json(DeleteRevisionResponse {
        deleted: true,
        id,
        revision: Some(rev),
    }))
}

// ── WAF Profiles ─────────────────────────────────────────────────────────────

async fn list_waf_profiles(
    State(state): State<Arc<CtrlApiState>>,
    headers: HeaderMap,
    Query(query): Query<TenantFilterQuery>,
) -> Result<Json<Vec<WafProfileConfig>>, ApiError> {
    let auth = AuthContext::authenticate(&headers, state.hub.store().as_ref()).await?;
    let filter = auth.resolve_read_tenant_filter(query.tenant_id.as_ref())?;
    let profiles = state.hub.store().list_waf_profiles(filter.as_ref()).await?;
    Ok(Json(profiles))
}

async fn get_waf_profile(
    State(state): State<Arc<CtrlApiState>>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<Json<WafProfileConfig>, ApiError> {
    let auth = AuthContext::authenticate(&headers, state.hub.store().as_ref()).await?;
    let wid = WafProfileId::new(&id);
    let profile = state
        .hub
        .store()
        .get_waf_profile(&wid)
        .await?
        .ok_or_else(|| ApiError::NotFound(format!("waf profile `{id}` not found")))?;
    auth.require_read_entity_tenant(profile.tenant_id.as_ref())?;
    Ok(Json(profile))
}

async fn upsert_waf_profile(
    State(state): State<Arc<CtrlApiState>>,
    headers: HeaderMap,
    Json(req): Json<WafProfileUpsertRequest>,
) -> Result<Json<UpsertRevisionResponse<WafProfileConfig>>, ApiError> {
    let auth = AuthContext::authenticate(&headers, state.hub.store().as_ref()).await?;
    if req.id.is_empty() {
        return Err(ApiError::BadRequest(
            "waf profile id must not be empty".to_owned(),
        ));
    }

    let tenant_id = match auth.token.role {
        ApiTokenRole::Admin => req.tenant_id,
        ApiTokenRole::TenantOperator => {
            let resolved = auth.resolve_write_tenant(req.tenant_id.as_ref())?;
            Some(resolved)
        }
        ApiTokenRole::ReadOnly => {
            return Err(ApiError::Forbidden(
                "read-only token cannot modify waf profiles".to_owned(),
            ));
        }
    };

    if let Some(existing) = state.hub.store().get_waf_profile(&req.id).await? {
        auth.require_existing_write_tenant(existing.tenant_id.as_ref())?;
        if auth.token.role != ApiTokenRole::Admin && existing.tenant_id != tenant_id {
            return Err(ApiError::Forbidden(
                "cannot reassign waf profile to another tenant".to_owned(),
            ));
        }
    }

    let content_sha256 = req
        .content_sha256
        .unwrap_or_else(|| compute_waf_bundle_sha256(&req.directives_bundle));

    let profile = WafProfileConfig {
        id: req.id,
        tenant_id,
        content_sha256,
        directives_bundle: req.directives_bundle,
    };
    let revision = state
        .hub
        .store()
        .upsert_waf_profile(profile.clone())
        .await?;
    state.hub.notify_revision();

    Ok(Json(UpsertRevisionResponse {
        revision,
        item: profile,
    }))
}

async fn delete_waf_profile(
    State(state): State<Arc<CtrlApiState>>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<Json<DeleteRevisionResponse>, ApiError> {
    let auth = AuthContext::authenticate(&headers, state.hub.store().as_ref()).await?;
    let wid = WafProfileId::new(&id);
    let existing = state
        .hub
        .store()
        .get_waf_profile(&wid)
        .await?
        .ok_or_else(|| ApiError::NotFound(format!("waf profile `{id}` not found")))?;
    auth.require_existing_write_tenant(existing.tenant_id.as_ref())?;

    let revision = state.hub.store().delete_waf_profile(&wid).await?;
    let Some(rev) = revision else {
        return Err(ApiError::NotFound(format!("waf profile `{id}` not found")));
    };
    state.hub.notify_revision();
    Ok(Json(DeleteRevisionResponse {
        deleted: true,
        id,
        revision: Some(rev),
    }))
}

// ── Certificates ─────────────────────────────────────────────────────────────

async fn list_certs(
    State(state): State<Arc<CtrlApiState>>,
    headers: HeaderMap,
    Query(query): Query<TenantFilterQuery>,
) -> Result<Json<Vec<CertSummaryDto>>, ApiError> {
    let auth = AuthContext::authenticate(&headers, state.hub.store().as_ref()).await?;
    let filter = auth.resolve_read_tenant_filter(query.tenant_id.as_ref())?;
    let certs = state.hub.store().list_certificates(filter.as_ref()).await?;
    Ok(Json(certs.iter().map(CertSummaryDto::from).collect()))
}

async fn issue_cert(
    State(state): State<Arc<CtrlApiState>>,
    headers: HeaderMap,
    Json(req): Json<IssueCertRequest>,
) -> Result<Json<CertMutationResponse>, ApiError> {
    let auth = AuthContext::authenticate(&headers, state.hub.store().as_ref()).await?;
    let tenant_id = auth.resolve_write_tenant(req.tenant_id.as_ref())?;
    if let Some(ref cid) = req.cert_id
        && let Some(existing) = state.hub.store().get_certificate(cid).await?
    {
        auth.require_existing_write_tenant(Some(&existing.tenant_id))?;
    }

    let directory_url = match req.directory_url {
        Some(raw) => Url::parse(&raw)
            .map_err(|e| ApiError::BadRequest(format!("invalid directory_url: {e}")))?,
        None => state.default_acme_directory_url.clone().ok_or_else(|| {
            ApiError::BadRequest(
                "directory_url is required when no default ACME directory URL is configured"
                    .to_owned(),
            )
        })?,
    };

    let challenge_type = parse_challenge_type(req.challenge_type.as_deref())?;
    let key_algorithm = req
        .key_algorithm
        .as_deref()
        .map(parse_key_algorithm)
        .transpose()
        .map_err(|e| ApiError::BadRequest(e.to_string()))?;
    let account_key_algorithm = req
        .account_key_algorithm
        .as_deref()
        .map(parse_key_algorithm)
        .transpose()
        .map_err(|e| ApiError::BadRequest(e.to_string()))?;
    let subjects = req
        .subjects
        .iter()
        .map(|s| {
            SubjectId::try_new(s)
                .map_err(|e| ApiError::BadRequest(format!("invalid subject `{s}`: {e}")))
        })
        .collect::<Result<Vec<SubjectId>, _>>()?;

    let issued = state
        .acme
        .issue_acme_certificate_with_options(
            tenant_id,
            req.cert_id,
            subjects,
            &directory_url,
            challenge_type,
            key_algorithm,
            account_key_algorithm,
        )
        .await?;
    state.hub.notify_revision();

    Ok(Json(CertMutationResponse {
        revision: issued.revision,
        certificate: CertSummaryDto::from(&issued.certificate),
    }))
}

async fn upload_cert(
    State(state): State<Arc<CtrlApiState>>,
    headers: HeaderMap,
    Json(req): Json<UploadCertRequest>,
) -> Result<Json<CertMutationResponse>, ApiError> {
    let auth = AuthContext::authenticate(&headers, state.hub.store().as_ref()).await?;
    let tenant_id = auth.resolve_write_tenant(req.tenant_id.as_ref())?;
    if let Some(ref cid) = req.cert_id
        && let Some(existing) = state.hub.store().get_certificate(cid).await?
    {
        auth.require_existing_write_tenant(Some(&existing.tenant_id))?;
    }

    let uploaded = state
        .acme
        .upload_custom_certificate(
            tenant_id,
            req.cert_id,
            req.subjects,
            req.chain_pem,
            req.key_pem,
        )
        .await?;
    state.hub.notify_revision();

    Ok(Json(CertMutationResponse {
        revision: uploaded.revision,
        certificate: CertSummaryDto::from(&uploaded.certificate),
    }))
}

async fn delete_cert(
    State(state): State<Arc<CtrlApiState>>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<Json<DeleteRevisionResponse>, ApiError> {
    let auth = AuthContext::authenticate(&headers, state.hub.store().as_ref()).await?;
    let cid = CertId::new(&id);
    let existing = state
        .hub
        .store()
        .get_certificate(&cid)
        .await?
        .ok_or_else(|| ApiError::NotFound(format!("certificate `{id}` not found")))?;
    auth.require_existing_write_tenant(Some(&existing.tenant_id))?;

    let revision = state.hub.store().delete_certificate(&cid).await?;
    let Some(rev) = revision else {
        return Err(ApiError::NotFound(format!("certificate `{id}` not found")));
    };
    state.hub.notify_revision();
    Ok(Json(DeleteRevisionResponse {
        deleted: true,
        id,
        revision: Some(rev),
    }))
}

// ── Purge & Prefetch ─────────────────────────────────────────────────────────

async fn purge(
    State(state): State<Arc<CtrlApiState>>,
    headers: HeaderMap,
    Json(req): Json<PurgeApiRequest>,
) -> Result<Json<PurgeApiResponse>, ApiError> {
    let auth = AuthContext::authenticate(&headers, state.hub.store().as_ref()).await?;
    let site = state
        .hub
        .store()
        .get_site(&req.site_id)
        .await?
        .ok_or_else(|| ApiError::NotFound(format!("site `{}` not found", req.site_id)))?;
    auth.require_existing_write_tenant(Some(&site.tenant_id))?;

    let id = state.next_op_id.fetch_add(1, Ordering::Relaxed);
    let purge_req = PurgeRequest {
        id,
        site_id: req.site_id,
        kind: req.kind,
        mode: req.mode,
        issued_at_ms: now_unix_ms(),
    };
    let revision = state.hub.store().record_purge(purge_req.clone()).await?;
    state.hub.notify_revision();

    Ok(Json(PurgeApiResponse {
        revision,
        purge: purge_req,
    }))
}

async fn prefetch(
    State(state): State<Arc<CtrlApiState>>,
    headers: HeaderMap,
    Json(req): Json<PrefetchApiRequest>,
) -> Result<Json<PrefetchApiResponse>, ApiError> {
    let auth = AuthContext::authenticate(&headers, state.hub.store().as_ref()).await?;
    if req.urls.is_empty() {
        return Err(ApiError::BadRequest(
            "urls must contain at least one URL".to_owned(),
        ));
    }
    let site = state
        .hub
        .store()
        .get_site(&req.site_id)
        .await?
        .ok_or_else(|| ApiError::NotFound(format!("site `{}` not found", req.site_id)))?;
    auth.require_existing_write_tenant(Some(&site.tenant_id))?;

    let id = state.next_op_id.fetch_add(1, Ordering::Relaxed);
    let prefetch_req = PrefetchRequest {
        id,
        site_id: req.site_id,
        urls: req.urls,
    };
    let revision = state
        .hub
        .store()
        .record_prefetch(prefetch_req.clone())
        .await?;
    state.hub.notify_revision();

    Ok(Json(PrefetchApiResponse {
        revision,
        prefetch: prefetch_req,
    }))
}

// ── Nodes & Join Tokens (Admin only) ─────────────────────────────────────────

async fn create_join_token(
    State(state): State<Arc<CtrlApiState>>,
    headers: HeaderMap,
    Json(req): Json<CreateJoinTokenRequest>,
) -> Result<Json<CreateJoinTokenResponse>, ApiError> {
    let auth = AuthContext::authenticate(&headers, state.hub.store().as_ref()).await?;
    auth.require_admin()?;
    let ttl_secs = req.ttl_secs.unwrap_or(3600).max(1);
    let issued = state
        .hub
        .cluster_ca()
        .issue_join_token(req.node_id, ttl_secs)
        .await?;
    Ok(Json(CreateJoinTokenResponse {
        info: issued.info,
        join_token: issued.raw_token,
    }))
}

async fn list_nodes(
    State(state): State<Arc<CtrlApiState>>,
    headers: HeaderMap,
) -> Result<Json<Vec<nozdormu_proto::NodeStatusDto>>, ApiError> {
    let auth = AuthContext::authenticate(&headers, state.hub.store().as_ref()).await?;
    auth.require_admin()?;
    let mut nodes = state.hub.store().list_nodes().await?;
    for node in &mut nodes {
        node.connected = state.hub.is_node_connected(&node.node_id).await
            || state.hub.is_dns_node_connected(&node.node_id).await;
    }
    Ok(Json(nodes))
}

async fn renew_node_cert(
    State(state): State<Arc<CtrlApiState>>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<Json<RenewNodeCertResponse>, ApiError> {
    let auth = AuthContext::authenticate(&headers, state.hub.store().as_ref()).await?;
    auth.require_admin()?;
    let node_id = NodeId::new(id);
    let renewed = state.hub.renew_node_cert(&node_id).await?;
    Ok(Json(RenewNodeCertResponse {
        node_id,
        not_after_unix: renewed.not_after_unix,
    }))
}

// ── Telemetry & WAF Audit ────────────────────────────────────────────────────

async fn query_metrics_summary(
    State(state): State<Arc<CtrlApiState>>,
    headers: HeaderMap,
    Query(query): Query<MetricsQuery>,
) -> Result<Json<MetricsSummaryResponse>, ApiError> {
    let auth = AuthContext::authenticate(&headers, state.hub.store().as_ref()).await?;
    let tenant_filter = auth.resolve_read_tenant_filter(None)?;

    let sites = if let Some(ref sid) = query.site_id {
        if let Some(ref tid) = tenant_filter {
            let site = state
                .hub
                .store()
                .get_site(sid)
                .await?
                .ok_or_else(|| ApiError::NotFound(format!("site `{sid}` not found")))?;
            if &site.tenant_id != tid {
                return Err(ApiError::Forbidden(format!(
                    "token scoped to tenant `{tid}` cannot query metrics for site `{sid}`"
                )));
            }
        }
        state.hub.aggregated_site_metrics(Some(sid)).await
    } else if let Some(ref tid) = tenant_filter {
        let allowed_sites: HashSet<SiteId> = state
            .hub
            .store()
            .list_sites(Some(tid))
            .await?
            .into_iter()
            .map(|s| s.id)
            .collect();
        state
            .hub
            .aggregated_site_metrics(None)
            .await
            .into_iter()
            .filter(|m| allowed_sites.contains(&m.site_id))
            .collect()
    } else {
        state.hub.aggregated_site_metrics(None).await
    };

    Ok(Json(MetricsSummaryResponse { sites }))
}

async fn query_waf_audit(
    State(state): State<Arc<CtrlApiState>>,
    headers: HeaderMap,
    Query(query): Query<WafAuditQuery>,
) -> Result<Json<Vec<WafAuditEventDto>>, ApiError> {
    let auth = AuthContext::authenticate(&headers, state.hub.store().as_ref()).await?;
    let tenant_filter = auth.resolve_read_tenant_filter(None)?;
    let limit = query.limit.unwrap_or(100).min(1000);

    let scoped_sites: Option<Vec<SiteConfig>> = match (&tenant_filter, &query.site_id) {
        (Some(tid), Some(sid)) => {
            let site = state
                .hub
                .store()
                .get_site(sid)
                .await?
                .ok_or_else(|| ApiError::NotFound(format!("site `{sid}` not found")))?;
            if &site.tenant_id != tid {
                return Err(ApiError::Forbidden(format!(
                    "token scoped to tenant `{tid}` cannot query WAF audit logs for site `{sid}`"
                )));
            }
            Some(vec![site])
        }
        (Some(tid), None) => Some(state.hub.store().list_sites(Some(tid)).await?),
        (None, Some(sid)) => {
            let site = state
                .hub
                .store()
                .get_site(sid)
                .await?
                .ok_or_else(|| ApiError::NotFound(format!("site `{sid}` not found")))?;
            Some(vec![site])
        }
        (None, None) => None,
    };

    // Fetch a generous window from the ring buffer so post-filtering by site/tenant still returns
    // up to `limit` matching events.
    let fetch_cap = if scoped_sites.is_some() {
        state.hub.config().max_waf_audit_events.max(limit)
    } else {
        limit
    };
    let raw_events = state
        .hub
        .recent_waf_audit_events(query.node_id.as_ref(), fetch_cap)
        .await;

    let mut out = Vec::with_capacity(limit.min(raw_events.len()));
    for ev in raw_events {
        if out.len() >= limit {
            break;
        }
        let parsed = parse_audit_json(&ev);
        if let Some(ref sites) = scoped_sites
            && !event_matches_sites(
                &parsed,
                sites,
                tenant_filter.as_ref(),
                query.site_id.as_ref(),
            )
        {
            continue;
        }
        out.push(WafAuditEventDto {
            node_id: ev.node_id,
            received_at_ms: ev.received_at_ms,
            event: parsed,
        });
    }
    Ok(Json(out))
}

fn parse_audit_json(ev: &StoredWafAuditEvent) -> serde_json::Value {
    serde_json::from_slice(&ev.ocsf_json).unwrap_or_else(|_| {
        serde_json::Value::String(String::from_utf8_lossy(&ev.ocsf_json).into_owned())
    })
}

fn event_matches_sites(
    event: &serde_json::Value,
    sites: &[SiteConfig],
    tenant_id: Option<&TenantId>,
    requested_site: Option<&SiteId>,
) -> bool {
    if let Some(tid) = tenant_id
        && let Some(ev_tid) = event.get("tenant_id").and_then(serde_json::Value::as_str)
        && ev_tid != tid.as_str()
    {
        return false;
    }

    let event_site = event
        .get("site_id")
        .and_then(serde_json::Value::as_str)
        .or_else(|| {
            event
                .get("unmapped")
                .and_then(|u| u.get("site_id"))
                .and_then(serde_json::Value::as_str)
        });
    if let Some(es) = event_site {
        if let Some(req_site) = requested_site
            && es != req_site.as_str()
        {
            return false;
        }
        return sites.iter().any(|s| s.id.as_str() == es);
    }

    if let Some(host) = extract_event_host(event) {
        return sites
            .iter()
            .any(|s| s.hosts.iter().any(|pattern| host_matches(pattern, &host)));
    }

    if requested_site.is_none()
        && let Some(tid) = tenant_id
        && event
            .get("tenant_id")
            .and_then(serde_json::Value::as_str)
            .is_some_and(|v| v == tid.as_str())
    {
        return true;
    }

    false
}

fn extract_event_host(event: &serde_json::Value) -> Option<String> {
    let req = event.get("http_request")?;
    if let Some(hostname) = req
        .get("url")
        .and_then(|u| u.get("hostname"))
        .and_then(serde_json::Value::as_str)
    {
        return Some(hostname.to_ascii_lowercase());
    }
    if let Some(headers) = req.get("headers").and_then(serde_json::Value::as_object) {
        for key in ["host", "Host", ":authority"] {
            if let Some(val) = headers.get(key).and_then(serde_json::Value::as_str) {
                let host = val.split(':').next().unwrap_or(val);
                return Some(host.to_ascii_lowercase());
            }
        }
    }
    if let Some(headers) = req.get("headers").and_then(serde_json::Value::as_array) {
        for item in headers {
            if let Some(arr) = item.as_array()
                && arr.len() >= 2
                && let (Some(k), Some(v)) = (arr[0].as_str(), arr[1].as_str())
                && k.eq_ignore_ascii_case("host")
            {
                let host = v.split(':').next().unwrap_or(v);
                return Some(host.to_ascii_lowercase());
            }
        }
    }
    None
}

fn host_matches(pattern: &str, host: &str) -> bool {
    let pattern = pattern.to_ascii_lowercase();
    if pattern == host {
        return true;
    }
    if let Some(suffix) = pattern.strip_prefix("*.")
        && let Some(prefix) = host.strip_suffix(suffix)
    {
        return prefix.ends_with('.')
            && prefix.len() > 1
            && !prefix[..prefix.len() - 1].contains('.');
    }
    false
}

fn parse_challenge_type(raw: Option<&str>) -> Result<ChallengeType, ApiError> {
    match raw {
        None => Ok(ChallengeType::Http01),
        Some(val) if val.eq_ignore_ascii_case("http-01") || val.eq_ignore_ascii_case("http01") => {
            Ok(ChallengeType::Http01)
        }
        Some(val)
            if val.eq_ignore_ascii_case("tls-alpn-01") || val.eq_ignore_ascii_case("tlsalpn01") =>
        {
            Ok(ChallengeType::TlsAlpn01)
        }
        Some(val) if val.eq_ignore_ascii_case("dns-01") || val.eq_ignore_ascii_case("dns01") => {
            Ok(ChallengeType::Dns01)
        }
        Some(other) => Err(ApiError::BadRequest(format!(
            "unsupported challenge_type `{other}`; expected http-01, tls-alpn-01, or dns-01"
        ))),
    }
}

fn compute_waf_bundle_sha256(bundle: &[(String, Vec<u8>)]) -> [u8; 32] {
    let mut sorted: Vec<(&str, &[u8])> = bundle
        .iter()
        .map(|(path, bytes)| (path.as_str(), bytes.as_slice()))
        .collect();
    sorted.sort_by(|a, b| a.0.cmp(b.0));

    let mut buf = Vec::new();
    for (path, bytes) in sorted {
        let plen = u32::try_from(path.len()).unwrap_or(u32::MAX);
        let blen = u32::try_from(bytes.len()).unwrap_or(u32::MAX);
        buf.extend_from_slice(&plen.to_be_bytes());
        buf.extend_from_slice(path.as_bytes());
        buf.extend_from_slice(&blen.to_be_bytes());
        buf.extend_from_slice(bytes);
    }
    sha256_bytes(&buf)
}

// ── Authoritative DNS, GSLB, DNSSEC & Geo Overrides ──────────────────────────

async fn list_dns_zones(
    State(state): State<Arc<CtrlApiState>>,
    headers: HeaderMap,
    Query(query): Query<TenantFilterQuery>,
) -> Result<Json<Vec<DnsZoneConfig>>, ApiError> {
    let auth = AuthContext::authenticate(&headers, state.hub.store().as_ref()).await?;
    let filter = auth.resolve_read_tenant_filter(query.tenant_id.as_ref())?;
    let zones = state.hub.store().list_dns_zones(filter.as_ref()).await?;
    Ok(Json(zones))
}

async fn get_dns_zone(
    State(state): State<Arc<CtrlApiState>>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<Json<DnsZoneConfig>, ApiError> {
    let auth = AuthContext::authenticate(&headers, state.hub.store().as_ref()).await?;
    let zid = DnsZoneId::new(&id);
    let zone = state
        .hub
        .store()
        .get_dns_zone(&zid)
        .await?
        .ok_or_else(|| ApiError::NotFound(format!("dns zone `{id}` not found")))?;
    auth.require_read_entity_tenant(Some(&zone.tenant_id))?;
    Ok(Json(zone))
}

async fn upsert_dns_zone(
    State(state): State<Arc<CtrlApiState>>,
    headers: HeaderMap,
    Json(req): Json<DnsZoneUpsertRequest>,
) -> Result<Json<UpsertRevisionResponse<DnsZoneConfig>>, ApiError> {
    let auth = AuthContext::authenticate(&headers, state.hub.store().as_ref()).await?;
    if req.id.is_empty() {
        return Err(ApiError::BadRequest(
            "dns zone id must not be empty".to_owned(),
        ));
    }
    let canonical = canonicalize_origin(&req.origin);
    if canonical.is_empty() {
        return Err(ApiError::BadRequest(
            "dns zone origin must not be empty".to_owned(),
        ));
    }
    let _ = canonical_dns_name_wire(&canonical)?;
    if req.primary_ns.trim().is_empty() || req.admin_mbox.trim().is_empty() {
        return Err(ApiError::BadRequest(
            "primary_ns and admin_mbox must not be empty".to_owned(),
        ));
    }

    let tenant_id = auth.resolve_write_tenant(req.tenant_id.as_ref())?;
    if let Some(existing) = state.hub.store().get_dns_zone(&req.id).await? {
        auth.require_existing_write_tenant(Some(&existing.tenant_id))?;
        if existing.tenant_id != tenant_id {
            return Err(ApiError::Forbidden(
                "cannot reassign existing dns zone to a different tenant".to_owned(),
            ));
        }
    }

    let zone = DnsZoneConfig {
        id: req.id,
        tenant_id,
        origin: canonical,
        primary_ns: req.primary_ns.trim().to_ascii_lowercase(),
        admin_mbox: req.admin_mbox.trim().to_ascii_lowercase(),
        soa_serial: req.soa_serial,
        refresh_secs: req.refresh_secs,
        retry_secs: req.retry_secs,
        expire_secs: req.expire_secs,
        minimum_ttl_secs: req.minimum_ttl_secs,
        ns_records: req.ns_records,
        dnssec_enabled: req.dnssec_enabled,
        enabled: req.enabled,
    };

    let revision = state.hub.store().upsert_dns_zone(zone.clone()).await?;
    state.hub.notify_dns_revision();

    Ok(Json(UpsertRevisionResponse {
        revision,
        item: zone,
    }))
}

async fn delete_dns_zone(
    State(state): State<Arc<CtrlApiState>>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<Json<DeleteRevisionResponse>, ApiError> {
    let auth = AuthContext::authenticate(&headers, state.hub.store().as_ref()).await?;
    let zid = DnsZoneId::new(&id);
    let existing = state
        .hub
        .store()
        .get_dns_zone(&zid)
        .await?
        .ok_or_else(|| ApiError::NotFound(format!("dns zone `{id}` not found")))?;
    auth.require_existing_write_tenant(Some(&existing.tenant_id))?;

    let revision = state.hub.store().delete_dns_zone(&zid).await?;
    let Some(rev) = revision else {
        return Err(ApiError::NotFound(format!("dns zone `{id}` not found")));
    };
    state.hub.notify_dns_revision();
    Ok(Json(DeleteRevisionResponse {
        deleted: true,
        id,
        revision: Some(rev),
    }))
}

async fn list_dns_records(
    State(state): State<Arc<CtrlApiState>>,
    headers: HeaderMap,
    Path(zone_id): Path<String>,
    Query(query): Query<TenantFilterQuery>,
) -> Result<Json<Vec<DnsRecordConfig>>, ApiError> {
    let auth = AuthContext::authenticate(&headers, state.hub.store().as_ref()).await?;
    let zid = DnsZoneId::new(&zone_id);
    let zone = state
        .hub
        .store()
        .get_dns_zone(&zid)
        .await?
        .ok_or_else(|| ApiError::NotFound(format!("dns zone `{zone_id}` not found")))?;
    auth.require_read_entity_tenant(Some(&zone.tenant_id))?;
    let filter = auth.resolve_read_tenant_filter(query.tenant_id.as_ref())?;
    let records = state
        .hub
        .store()
        .list_dns_records(Some(&zid), filter.as_ref())
        .await?;
    Ok(Json(records))
}

async fn get_dns_record(
    State(state): State<Arc<CtrlApiState>>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<Json<DnsRecordConfig>, ApiError> {
    let auth = AuthContext::authenticate(&headers, state.hub.store().as_ref()).await?;
    let rid = DnsRecordId::new(&id);
    let record = state
        .hub
        .store()
        .get_dns_record(&rid)
        .await?
        .ok_or_else(|| ApiError::NotFound(format!("dns record `{id}` not found")))?;
    auth.require_read_entity_tenant(Some(&record.tenant_id))?;
    Ok(Json(record))
}

async fn upsert_dns_record(
    State(state): State<Arc<CtrlApiState>>,
    headers: HeaderMap,
    Path(zone_id): Path<String>,
    Json(req): Json<DnsRecordUpsertRequest>,
) -> Result<Json<UpsertRevisionResponse<DnsRecordConfig>>, ApiError> {
    let auth = AuthContext::authenticate(&headers, state.hub.store().as_ref()).await?;
    if req.id.is_empty() {
        return Err(ApiError::BadRequest(
            "dns record id must not be empty".to_owned(),
        ));
    }
    if req.name.trim().is_empty() {
        return Err(ApiError::BadRequest(
            "dns record name must not be empty".to_owned(),
        ));
    }

    let zid = DnsZoneId::new(&zone_id);
    let zone = state
        .hub
        .store()
        .get_dns_zone(&zid)
        .await?
        .ok_or_else(|| ApiError::NotFound(format!("dns zone `{zone_id}` not found")))?;
    auth.require_existing_write_tenant(Some(&zone.tenant_id))?;

    let requested_tenant = req.tenant_id.unwrap_or_else(|| zone.tenant_id.clone());
    if requested_tenant != zone.tenant_id {
        return Err(ApiError::Forbidden(
            "dns record tenant_id must match parent zone tenant_id".to_owned(),
        ));
    }
    if let Some(existing) = state.hub.store().get_dns_record(&req.id).await? {
        auth.require_existing_write_tenant(Some(&existing.tenant_id))?;
        if existing.zone_id != zid {
            return Err(ApiError::Conflict(
                "cannot move existing dns record to a different zone".to_owned(),
            ));
        }
    }

    // Validate RFC 1034 §3.6.2 / RFC 1912 §2.4 CNAME coexistence rules.
    let norm_owner = normalize_record_owner(&req.name, &zone);
    let is_cname = matches!(req.data, DnsRecordData::CNAME(_));
    if is_cname && norm_owner == "@" {
        return Err(ApiError::BadRequest(
            "CNAME is forbidden at the zone apex (`@`); use Alias instead".to_owned(),
        ));
    }
    let zone_records = state.hub.store().list_dns_records(Some(&zid), None).await?;
    for other in &zone_records {
        if other.id == req.id {
            continue;
        }
        if normalize_record_owner(&other.name, &zone) == norm_owner
            && (is_cname || matches!(other.data, DnsRecordData::CNAME(_)))
        {
            return Err(ApiError::Conflict(format!(
                "CNAME cannot coexist with other records at owner `{norm_owner}`"
            )));
        }
    }

    let record = DnsRecordConfig {
        id: req.id,
        zone_id: zid,
        tenant_id: zone.tenant_id,
        name: req.name.trim().to_ascii_lowercase(),
        ttl: req.ttl,
        geo_view: req.geo_view,
        asn_filter: req.asn_filter,
        enabled: req.enabled,
        data: req.data,
    };

    let revision = state.hub.store().upsert_dns_record(record.clone()).await?;
    state.hub.notify_dns_revision();

    Ok(Json(UpsertRevisionResponse {
        revision,
        item: record,
    }))
}

async fn delete_dns_record(
    State(state): State<Arc<CtrlApiState>>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<Json<DeleteRevisionResponse>, ApiError> {
    let auth = AuthContext::authenticate(&headers, state.hub.store().as_ref()).await?;
    let rid = DnsRecordId::new(&id);
    let existing = state
        .hub
        .store()
        .get_dns_record(&rid)
        .await?
        .ok_or_else(|| ApiError::NotFound(format!("dns record `{id}` not found")))?;
    auth.require_existing_write_tenant(Some(&existing.tenant_id))?;

    let revision = state.hub.store().delete_dns_record(&rid).await?;
    let Some(rev) = revision else {
        return Err(ApiError::NotFound(format!("dns record `{id}` not found")));
    };
    state.hub.notify_dns_revision();
    Ok(Json(DeleteRevisionResponse {
        deleted: true,
        id,
        revision: Some(rev),
    }))
}

async fn enable_zone_dnssec(
    State(state): State<Arc<CtrlApiState>>,
    headers: HeaderMap,
    Path(zone_id): Path<String>,
    body: Bytes,
) -> Result<Json<EnableDnssecResponse>, ApiError> {
    let auth = AuthContext::authenticate(&headers, state.hub.store().as_ref()).await?;
    let req: EnableDnssecRequest = if body.is_empty() {
        EnableDnssecRequest::default()
    } else {
        serde_json::from_slice(&body)
            .map_err(|e| ApiError::BadRequest(format!("invalid JSON body: {e}")))?
    };

    let zid = DnsZoneId::new(&zone_id);
    let mut zone = state
        .hub
        .store()
        .get_dns_zone(&zid)
        .await?
        .ok_or_else(|| ApiError::NotFound(format!("dns zone `{zone_id}` not found")))?;
    auth.require_existing_write_tenant(Some(&zone.tenant_id))?;

    let existing_keys = state.hub.store().list_dnssec_keys(Some(&zid)).await?;
    let ksk_active = existing_keys.iter().any(|k| k.active && k.is_ksk);
    let zone_signing_active = existing_keys.iter().any(|k| k.active && !k.is_ksk);

    let mut latest_rev = None;
    let mut key_ids = Vec::new();
    let mut ds_records = Vec::new();

    if req.rotate || !ksk_active || !zone_signing_active {
        let ksk = generate_ecdsa_p256_dnssec_key(&zone, true, state.hub.cipher())?;
        let zsk = generate_ecdsa_p256_dnssec_key(&zone, false, state.hub.cipher())?;
        key_ids.push(ksk.key_id.clone());
        key_ids.push(zsk.key_id.clone());
        ds_records.push(ds_dto_from_key(&ksk));

        let _ = state.hub.store().upsert_dnssec_key(ksk).await?;
        latest_rev = Some(state.hub.store().upsert_dnssec_key(zsk).await?);
    } else {
        for key in &existing_keys {
            if key.active {
                key_ids.push(key.key_id.clone());
                if key.is_ksk {
                    ds_records.push(ds_dto_from_key(key));
                }
            }
        }
    }

    if !zone.dnssec_enabled {
        zone.dnssec_enabled = true;
        latest_rev = Some(state.hub.store().upsert_dns_zone(zone.clone()).await?);
    }

    let revision = match latest_rev {
        Some(r) => {
            state.hub.notify_dns_revision();
            r
        }
        None => state.hub.store().current_dns_revision().await?,
    };

    Ok(Json(EnableDnssecResponse {
        revision,
        zone,
        ds_records,
        key_ids,
    }))
}

async fn get_zone_dnssec_ds(
    State(state): State<Arc<CtrlApiState>>,
    headers: HeaderMap,
    Path(zone_id): Path<String>,
) -> Result<Json<ZoneDnssecDsResponse>, ApiError> {
    let auth = AuthContext::authenticate(&headers, state.hub.store().as_ref()).await?;
    let zid = DnsZoneId::new(&zone_id);
    let zone = state
        .hub
        .store()
        .get_dns_zone(&zid)
        .await?
        .ok_or_else(|| ApiError::NotFound(format!("dns zone `{zone_id}` not found")))?;
    auth.require_read_entity_tenant(Some(&zone.tenant_id))?;

    let keys = state.hub.store().list_dnssec_keys(Some(&zid)).await?;
    let ds_records = keys
        .iter()
        .filter(|k| k.active && k.is_ksk)
        .map(ds_dto_from_key)
        .collect();

    Ok(Json(ZoneDnssecDsResponse {
        zone_id: zone.id.clone(),
        origin: zone.canonical_origin(),
        dnssec_enabled: zone.dnssec_enabled,
        ds_records,
    }))
}

async fn list_gslb_pools(
    State(state): State<Arc<CtrlApiState>>,
    headers: HeaderMap,
    Query(query): Query<TenantFilterQuery>,
) -> Result<Json<Vec<GslbPoolConfig>>, ApiError> {
    let auth = AuthContext::authenticate(&headers, state.hub.store().as_ref()).await?;
    let filter = auth.resolve_read_tenant_filter(query.tenant_id.as_ref())?;
    let pools = state.hub.store().list_gslb_pools(filter.as_ref()).await?;
    Ok(Json(pools))
}

async fn get_gslb_pool(
    State(state): State<Arc<CtrlApiState>>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<Json<GslbPoolConfig>, ApiError> {
    let auth = AuthContext::authenticate(&headers, state.hub.store().as_ref()).await?;
    let pid = GslbPoolId::new(&id);
    let pool = state
        .hub
        .store()
        .get_gslb_pool(&pid)
        .await?
        .ok_or_else(|| ApiError::NotFound(format!("gslb pool `{id}` not found")))?;
    auth.require_read_entity_tenant(Some(&pool.tenant_id))?;
    Ok(Json(pool))
}

async fn upsert_gslb_pool(
    State(state): State<Arc<CtrlApiState>>,
    headers: HeaderMap,
    Json(req): Json<GslbPoolUpsertRequest>,
) -> Result<Json<UpsertRevisionResponse<GslbPoolConfig>>, ApiError> {
    let auth = AuthContext::authenticate(&headers, state.hub.store().as_ref()).await?;
    if req.id.is_empty() {
        return Err(ApiError::BadRequest(
            "gslb pool id must not be empty".to_owned(),
        ));
    }
    if req.max_answers == 0 {
        return Err(ApiError::BadRequest(
            "gslb pool max_answers must be >= 1".to_owned(),
        ));
    }
    if req.overload_threshold_bps > 10_000 || req.error_5xx_threshold_bps > 10_000 {
        return Err(ApiError::BadRequest(
            "gslb thresholds must be in basis points (0..=10000)".to_owned(),
        ));
    }
    for ep in &req.endpoints {
        if ep.id.trim().is_empty() {
            return Err(ApiError::BadRequest(
                "gslb endpoint id must not be empty".to_owned(),
            ));
        }
        if ep.ipv4.is_none() && ep.ipv6.is_none() {
            return Err(ApiError::BadRequest(format!(
                "gslb endpoint `{}` must specify ipv4 or ipv6",
                ep.id
            )));
        }
    }

    let tenant_id = auth.resolve_write_tenant(req.tenant_id.as_ref())?;
    if let Some(existing) = state.hub.store().get_gslb_pool(&req.id).await? {
        auth.require_existing_write_tenant(Some(&existing.tenant_id))?;
        if existing.tenant_id != tenant_id {
            return Err(ApiError::Forbidden(
                "cannot reassign existing gslb pool to a different tenant".to_owned(),
            ));
        }
    }

    let pool = GslbPoolConfig {
        id: req.id,
        tenant_id,
        endpoints: req.endpoints,
        backup_pool_id: req.backup_pool_id,
        max_answers: req.max_answers,
        ttl_secs: req.ttl_secs,
        overload_threshold_bps: req.overload_threshold_bps,
        error_5xx_threshold_bps: req.error_5xx_threshold_bps,
        health_check: req.health_check,
        fail_open: req.fail_open,
    };

    let revision = state.hub.store().upsert_gslb_pool(pool.clone()).await?;
    state.hub.notify_dns_revision();

    Ok(Json(UpsertRevisionResponse {
        revision,
        item: pool,
    }))
}

async fn delete_gslb_pool(
    State(state): State<Arc<CtrlApiState>>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<Json<DeleteRevisionResponse>, ApiError> {
    let auth = AuthContext::authenticate(&headers, state.hub.store().as_ref()).await?;
    let pid = GslbPoolId::new(&id);
    let existing = state
        .hub
        .store()
        .get_gslb_pool(&pid)
        .await?
        .ok_or_else(|| ApiError::NotFound(format!("gslb pool `{id}` not found")))?;
    auth.require_existing_write_tenant(Some(&existing.tenant_id))?;

    let revision = state.hub.store().delete_gslb_pool(&pid).await?;
    let Some(rev) = revision else {
        return Err(ApiError::NotFound(format!("gslb pool `{id}` not found")));
    };
    state.hub.notify_dns_revision();
    Ok(Json(DeleteRevisionResponse {
        deleted: true,
        id,
        revision: Some(rev),
    }))
}

async fn get_gslb_health(
    State(state): State<Arc<CtrlApiState>>,
    headers: HeaderMap,
    Query(query): Query<TenantFilterQuery>,
) -> Result<Json<GslbHealthSnapshot>, ApiError> {
    let auth = AuthContext::authenticate(&headers, state.hub.store().as_ref()).await?;
    let tenant_filter = auth.resolve_read_tenant_filter(query.tenant_id.as_ref())?;
    let mut snapshot = state.hub.build_gslb_health_snapshot().await?;
    if let Some(tid) = tenant_filter {
        let allowed_pools: HashSet<GslbPoolId> = state
            .hub
            .store()
            .list_gslb_pools(Some(&tid))
            .await?
            .into_iter()
            .map(|p| p.id)
            .collect();
        snapshot
            .endpoints
            .retain(|ep| allowed_pools.contains(&ep.pool_id));
    }
    Ok(Json(snapshot))
}

async fn list_geo_overrides(
    State(state): State<Arc<CtrlApiState>>,
    headers: HeaderMap,
) -> Result<Json<Vec<GeoOverrideRule>>, ApiError> {
    let auth = AuthContext::authenticate(&headers, state.hub.store().as_ref()).await?;
    if !matches!(
        auth.token.role,
        ApiTokenRole::Admin | ApiTokenRole::ReadOnly
    ) {
        return Err(ApiError::Forbidden(
            "admin or read-only privileges required to list geo-overrides".to_owned(),
        ));
    }
    let rules = state.hub.store().list_geo_overrides().await?;
    Ok(Json(rules))
}

async fn upsert_geo_override(
    State(state): State<Arc<CtrlApiState>>,
    headers: HeaderMap,
    Json(req): Json<GeoOverrideUpsertRequest>,
) -> Result<Json<UpsertRevisionResponse<GeoOverrideRule>>, ApiError> {
    let auth = AuthContext::authenticate(&headers, state.hub.store().as_ref()).await?;
    auth.require_admin()?;
    if req.id.trim().is_empty() {
        return Err(ApiError::BadRequest(
            "geo-override id must not be empty".to_owned(),
        ));
    }
    validate_cidr(&req.cidr)?;

    let rule = GeoOverrideRule {
        id: req.id,
        cidr: req.cidr,
        country: req.country,
        region: req.region,
        asn: req.asn,
        isp_tag: req.isp_tag,
        lat_e7: req.lat_e7,
        lon_e7: req.lon_e7,
    };

    let revision = state.hub.store().upsert_geo_override(rule.clone()).await?;
    state.hub.notify_dns_revision();

    Ok(Json(UpsertRevisionResponse {
        revision,
        item: rule,
    }))
}

async fn delete_geo_override(
    State(state): State<Arc<CtrlApiState>>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<Json<DeleteRevisionResponse>, ApiError> {
    let auth = AuthContext::authenticate(&headers, state.hub.store().as_ref()).await?;
    auth.require_admin()?;
    let revision = state.hub.store().delete_geo_override(&id).await?;
    let Some(rev) = revision else {
        return Err(ApiError::NotFound(format!("geo-override `{id}` not found")));
    };
    state.hub.notify_dns_revision();
    Ok(Json(DeleteRevisionResponse {
        deleted: true,
        id,
        revision: Some(rev),
    }))
}

fn validate_cidr(raw: &str) -> Result<(), ApiError> {
    let Some((ip_str, prefix_str)) = raw.trim().split_once('/') else {
        return Err(ApiError::BadRequest(format!(
            "invalid CIDR `{raw}`: expected <ip>/<prefix>"
        )));
    };
    let ip: IpAddr = ip_str
        .parse()
        .map_err(|_| ApiError::BadRequest(format!("invalid CIDR IP `{ip_str}`")))?;
    let prefix: u8 = prefix_str
        .parse()
        .map_err(|_| ApiError::BadRequest(format!("invalid CIDR prefix `{prefix_str}`")))?;
    let max_prefix = match ip {
        IpAddr::V4(_) => 32,
        IpAddr::V6(_) => 128,
    };
    if prefix > max_prefix {
        return Err(ApiError::BadRequest(format!(
            "CIDR prefix `{prefix}` exceeds maximum `{max_prefix}`"
        )));
    }
    Ok(())
}

fn normalize_record_owner(name: &str, zone: &DnsZoneConfig) -> String {
    let trimmed = name.trim().trim_end_matches('.').to_ascii_lowercase();
    let origin = zone.canonical_origin();
    if trimmed.is_empty() || trimmed == "@" || trimmed == origin {
        return "@".to_owned();
    }
    if origin != "."
        && let Some(rel) = trimmed.strip_suffix(&format!(".{origin}"))
    {
        return rel.to_owned();
    }
    trimmed
}

fn canonical_dns_name_wire(domain: &str) -> Result<Vec<u8>, ApiError> {
    let norm = canonicalize_origin(domain);
    if norm == "." {
        return Ok(vec![0]);
    }
    let mut wire = Vec::with_capacity(norm.len() + 2);
    for label in norm.split('.') {
        if label.is_empty() || label.len() > 63 {
            return Err(ApiError::BadRequest(format!(
                "invalid DNS label `{label}` in `{domain}`"
            )));
        }
        wire.push(u8::try_from(label.len()).unwrap_or(63));
        wire.extend_from_slice(label.as_bytes());
    }
    wire.push(0);
    if wire.len() > 255 {
        return Err(ApiError::BadRequest(format!(
            "DNS name `{domain}` exceeds 255 wire bytes"
        )));
    }
    Ok(wire)
}

fn compute_dnskey_tag(dnskey_rdata: &[u8]) -> u16 {
    let mut ac: u32 = 0;
    for (i, &b) in dnskey_rdata.iter().enumerate() {
        if i & 1 == 1 {
            ac = ac.wrapping_add(u32::from(b));
        } else {
            ac = ac.wrapping_add(u32::from(b) << 8);
        }
    }
    ac = ac.wrapping_add((ac >> 16) & 0xFFFF);
    u16::try_from(ac & 0xFFFF).unwrap_or(0)
}

fn generate_ecdsa_p256_dnssec_key(
    zone: &DnsZoneConfig,
    is_ksk: bool,
    cipher: &nozdormu_ctrl_store::EnvelopeCipher,
) -> Result<DnssecKeyMaterial, ApiError> {
    let rng = SystemRandom::new();
    let pkcs8 =
        EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng).map_err(|_| {
            ApiError::BadRequest("failed to generate ECDSA P-256 DNSSEC key".to_owned())
        })?;
    let key_pair = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8.as_ref())
        .map_err(|_| ApiError::BadRequest("failed to parse generated DNSSEC key".to_owned()))?;
    let pub_bytes = key_pair.public_key().as_ref();
    if pub_bytes.len() != 65 || pub_bytes[0] != 0x04 {
        return Err(ApiError::BadRequest(
            "unexpected ECDSA P-256 public key format".to_owned(),
        ));
    }

    let flags: u16 = if is_ksk { 257 } else { 256 };
    let mut dnskey_rdata = Vec::with_capacity(68);
    dnskey_rdata.extend_from_slice(&flags.to_be_bytes());
    dnskey_rdata.push(3); // RFC 4034 protocol 3
    dnskey_rdata.push(13); // RFC 6605 ECDSAP256SHA256
    dnskey_rdata.extend_from_slice(&pub_bytes[1..65]);

    let key_tag = compute_dnskey_tag(&dnskey_rdata);
    let owner_wire = canonical_dns_name_wire(&zone.canonical_origin())?;
    let mut ds_input = Vec::with_capacity(owner_wire.len() + dnskey_rdata.len());
    ds_input.extend_from_slice(&owner_wire);
    ds_input.extend_from_slice(&dnskey_rdata);
    let ds_sha256_digest = sha256_bytes(&ds_input);

    let key_id = DnssecKeyMaterial::format_key_id(&zone.id, is_ksk, key_tag);
    let aad = SecretAad::dnssec_key(zone.tenant_id.as_str(), &key_id);
    let encrypted_private_key = cipher.seal(aad, pkcs8.as_ref())?;

    Ok(DnssecKeyMaterial {
        key_id,
        zone_id: zone.id.clone(),
        tenant_id: zone.tenant_id.clone(),
        key_tag,
        algorithm: 13,
        is_ksk,
        active: true,
        dnskey_rdata,
        ds_sha256_digest,
        encrypted_private_key,
    })
}

fn ds_dto_from_key(key: &DnssecKeyMaterial) -> DnssecDsRecordDto {
    let digest_hex = bytes_to_hex(&key.ds_sha256_digest);
    let ds_rdata_text = format!("{} {} 2 {digest_hex}", key.key_tag, key.algorithm);
    DnssecDsRecordDto {
        key_id: key.key_id.clone(),
        key_tag: key.key_tag,
        algorithm: key.algorithm,
        digest_type: 2,
        digest_hex,
        ds_rdata_text,
    }
}
