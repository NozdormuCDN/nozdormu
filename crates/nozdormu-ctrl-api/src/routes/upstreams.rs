use crate::{
    auth::AuthContext,
    dto::{
        DeleteRevisionResponse, OriginMtlsInput, TenantFilterQuery, UpsertRevisionResponse,
        UpstreamPoolResponse, UpstreamPoolUpsertRequest,
    },
    error::ApiError,
    server::CtrlApiState,
};
use axum::{
    Json,
    extract::{Path, Query, State},
    http::HeaderMap,
};
use nozdormu_ctrl_store::{EncryptedOriginMtls, SecretAad, UpstreamPoolConfig};
use nozdormu_proto::{CertId, TenantId, UpstreamPoolId};
use std::sync::Arc;

pub(super) async fn list_upstreams(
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

pub(super) async fn get_upstream(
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

pub(super) async fn upsert_upstream(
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
    let previous = state.hub.store().get_upstream_pool(&req.id).await?;
    if let Some(existing) = &previous {
        auth.require_existing_write_tenant(Some(&existing.tenant_id))?;
        if existing.tenant_id != tenant_id {
            return Err(ApiError::Forbidden(
                "cannot reassign existing upstream pool to a different tenant".to_owned(),
            ));
        }
    }

    if let Some(tls) = &req.origin_mtls {
        if req.endpoints.iter().any(|ep| !ep.tls) {
            return Err(ApiError::BadRequest(
                "origin authentication requires TLS on every endpoint".into(),
            ));
        }
        if !state
            .hub
            .store()
            .get_tenant(&tenant_id)
            .await?
            .is_some_and(|tenant| tenant.enabled)
        {
            return Err(ApiError::Forbidden(
                "origin authentication requires an enabled tenant".into(),
            ));
        }
        let ca = match tls {
            OriginMtlsInput::Managed { ca_pem, .. } | OriginMtlsInput::External { ca_pem, .. } => {
                ca_pem.as_deref()
            }
            OriginMtlsInput::ServerAuth { ca_pem } => Some(ca_pem.as_str()),
        };
        if let Some(pem) = ca {
            zilliax::Trust::from_pem(pem).map_err(|err| ApiError::BadRequest(err.to_string()))?;
        }
    }
    let origin_mtls = match req.origin_mtls {
        Some(tls) => Some(tls.seal(
            &state,
            &tenant_id,
            &req.id,
            req.pqc_strict,
            previous.as_ref().and_then(|p| p.origin_mtls.as_ref()),
        )?),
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
    let revision = state
        .hub
        .store()
        .exchange_upstream_pool(previous, Some(pool.clone()))
        .await?;
    if pool.managed_origin().is_some() {
        state.acme.wake();
    }
    state.hub.notify_revision();
    Ok(Json(UpsertRevisionResponse {
        revision,
        item: UpstreamPoolResponse::from(&pool),
    }))
}

impl OriginMtlsInput {
    fn seal(
        self,
        state: &CtrlApiState,
        tenant: &TenantId,
        pool: &UpstreamPoolId,
        strict: bool,
        previous: Option<&EncryptedOriginMtls>,
    ) -> Result<EncryptedOriginMtls, ApiError> {
        let invalid = |error: zilliax::Error| ApiError::BadRequest(error.to_string());
        Ok(match self {
            Self::Managed {
                takeover, ca_pem, ..
            } => {
                let current = match previous {
                    Some(EncryptedOriginMtls::External { .. }) if !takeover => {
                        return Err(ApiError::Conflict(
                            "set takeover to replace the external origin client".into(),
                        ));
                    }
                    Some(EncryptedOriginMtls::Managed { client, .. }) => client.clone(),
                    _ => None,
                };
                EncryptedOriginMtls::Managed {
                    managed: CertId::origin(tenant, pool),
                    ca_pem,
                    client: current,
                }
            }
            Self::External {
                client_cert_pem,
                client_key_pem,
                ca_pem,
            } => {
                let chain = zilliax::Chain::from_pem(&client_cert_pem).map_err(invalid)?;
                chain
                    .client_info(time::OffsetDateTime::now_utc())
                    .map_err(invalid)?;
                let provider = nozdormu_proto::tls::provider_for_pqc_strict(strict);
                chain
                    .certified_key(client_key_pem.expose_secret(), &provider)
                    .map_err(invalid)?;
                let aad = SecretAad::upstream_origin_mtls(tenant.as_str(), pool.as_str());
                let encrypted_client_key = state.hub.cipher().seal_text(aad, &client_key_pem)?;
                EncryptedOriginMtls::External {
                    client_cert_pem,
                    encrypted_client_key,
                    ca_pem,
                }
            }
            Self::ServerAuth { ca_pem } => EncryptedOriginMtls::ServerAuth { ca_pem },
        })
    }
}

pub(super) async fn delete_upstream(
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

    let rev = state
        .hub
        .store()
        .exchange_upstream_pool(Some(existing), None)
        .await?;
    state.hub.notify_revision();
    Ok(Json(DeleteRevisionResponse {
        deleted: true,
        id,
        revision: Some(rev),
    }))
}
