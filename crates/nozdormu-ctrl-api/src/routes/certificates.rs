use crate::{
    auth::AuthContext,
    dto::{
        CertMutationResponse, CertSummaryDto, CertificateAction, CertificateStatus,
        DeleteRevisionResponse, IssueCertRequest, TenantFilterQuery, TenantTrustBundle,
        UploadCertRequest,
    },
    error::ApiError,
    server::CtrlApiState,
};
use axum::{
    Json, Router,
    extract::{Path, Query, State},
    http::HeaderMap,
    routing::{get, post},
};
use lers::proto::ChallengeType;
use nozdormu_ctrl_acme::parse_key_algorithm;
use nozdormu_ctrl_store::{AuthorityScope, now_unix_ms};
use nozdormu_proto::{CertId, TenantId};
use std::sync::Arc;
use url::Url;

pub(super) fn router() -> Router<Arc<CtrlApiState>> {
    Router::new()
        .route("/api/v1/certs", get(list_certs))
        .route("/api/v1/certs/issue", post(issue_cert))
        .route("/api/v1/certs/upload", post(upload_cert))
        .route(
            "/api/v1/certs/{id}",
            get(status).post(operate).delete(delete_cert),
        )
        .route("/api/v1/tenants/{id}/site-trust", get(trust::<false>))
        .route("/api/v1/tenants/{id}/origin-trust", get(trust::<true>))
}

async fn list_certs(
    State(state): State<Arc<CtrlApiState>>,
    headers: HeaderMap,
    Query(query): Query<TenantFilterQuery>,
) -> Result<Json<Vec<CertSummaryDto>>, ApiError> {
    let auth = AuthContext::authenticate(&headers, state.hub.store().as_ref()).await?;
    let filter = auth.resolve_read_tenant_filter(query.tenant_id.as_ref())?;
    let certs = state.hub.store().list_certificates(filter.as_ref()).await?;
    Ok(Json(
        certs.iter().map(crate::dto::cert_summary_dto).collect(),
    ))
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

    let explicit = req.directory_url.is_some();
    let mut directory_url = state.directory()?;
    if let Some(raw) = req.directory_url {
        let requested = Url::parse(&raw)
            .map_err(|e| ApiError::BadRequest(format!("invalid directory_url: {e}")))?;
        if requested != directory_url {
            auth.require_admin()?;
            directory_url = requested;
        }
    }
    let challenge_type =
        if req.challenge_type.is_none() && req.subjects.iter().any(|s| s.starts_with("*.")) {
            ChallengeType::Dns01
        } else {
            parse_challenge_type(req.challenge_type.as_deref())?
        };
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
        .map(|s| zilliax::normalize_name(s).map_err(nozdormu_ctrl_acme::AcmeError::from))
        .collect::<Result<Vec<_>, _>>()?;
    let local = subjects
        .iter()
        .filter(|s| zilliax::private_by_default(s))
        .count();
    if local > 0 && !req.private && !explicit && local != subjects.len() {
        return Err(ApiError::BadRequest(
            "choose an issuer for mixed public and private subjects".into(),
        ));
    }
    let (source, challenge) = if req.private || (local > 0 && !explicit) {
        if explicit || account_key_algorithm.is_some() || req.challenge_type.is_some() {
            return Err(ApiError::BadRequest(
                "ACME options require a public issuer".into(),
            ));
        }
        (zilliax::Source::Private, zilliax::Challenge::Auto)
    } else {
        (
            zilliax::Source::Acme {
                directory: directory_url.to_string(),
            },
            zilliax::Challenge::try_from(&challenge_type)
                .map_err(nozdormu_ctrl_acme::AcmeError::from)?,
        )
    };
    let issued = state
        .acme
        .issue(nozdormu_ctrl_acme::CertificateOrder {
            tenant_id,
            cert_id: req.cert_id,
            subjects,
            source,
            challenge,
            key_algorithm,
            account_key_algorithm,
        })
        .await?;
    state.hub.notify_revision();

    Ok(Json(CertMutationResponse {
        revision: issued.revision,
        certificate: crate::dto::cert_summary_dto(&issued.certificate),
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
        certificate: crate::dto::cert_summary_dto(&uploaded.certificate),
    }))
}

async fn delete_cert(
    State(state): State<Arc<CtrlApiState>>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<Json<DeleteRevisionResponse>, ApiError> {
    let auth = AuthContext::authenticate(&headers, state.hub.store().as_ref()).await?;
    let cid = CertId::new(&id);
    if let Some(mut record) = state.hub.store().get_certificate_lifecycle(&cid).await? {
        auth.require_existing_write_tenant(Some(&record.tenant()))?;
        if record.origin_pool().is_some() {
            return Err(ApiError::Conflict(
                "manage the client binding through its upstream pool".into(),
            ));
        }
        if record.is_resolver() {
            return Err(ApiError::Conflict(
                "manage the resolver in embedded_dns".into(),
            ));
        }
        if !record.owners.is_empty() {
            return Err(ApiError::Conflict(
                "remove the referencing sites or disable automatic HTTPS first".into(),
            ));
        }
        record.state.withdraw();
        let saved = state
            .hub
            .store()
            .commit_certificate_lifecycle(record)
            .await?;
        state.acme.wake();
        state.hub.notify_revision();
        return Ok(Json(DeleteRevisionResponse {
            deleted: true,
            id,
            revision: Some(saved.revision),
        }));
    }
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

async fn status(
    State(state): State<Arc<CtrlApiState>>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<Json<CertificateStatus>, ApiError> {
    let store = state.hub.store();
    let auth = AuthContext::authenticate(&headers, store.as_ref()).await?;
    let id = CertId::new(id);
    if let Some(record) = store.get_certificate_lifecycle(&id).await? {
        auth.require_read_entity_tenant(Some(&record.tenant()))?;
        return Ok(Json(crate::dto::certificate_status_from_lifecycle(record)));
    }
    let cert = store
        .get_certificate(&id)
        .await?
        .ok_or_else(|| ApiError::NotFound(format!("certificate {id} not found")))?;
    auth.require_read_entity_tenant(Some(&cert.tenant_id))?;
    Ok(Json(CertificateStatus::External(
        crate::dto::cert_summary_dto(&cert),
    )))
}

async fn operate(
    State(state): State<Arc<CtrlApiState>>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(action): Json<CertificateAction>,
) -> Result<Json<CertificateStatus>, ApiError> {
    let store = state.hub.store();
    let auth = AuthContext::authenticate(&headers, store.as_ref()).await?;
    let id = CertId::new(id);
    let tenant = if matches!(action, CertificateAction::Adopt { .. }) {
        auth.require_admin()?;
        store.get_certificate(&id).await?.map(|cert| cert.tenant_id)
    } else {
        let record = store.get_certificate_lifecycle(&id).await?;
        if record
            .as_ref()
            .is_some_and(nozdormu_ctrl_store::CertificateLifecycle::is_resolver)
        {
            auth.require_admin()?;
        }
        record.map(|r| r.tenant())
    }
    .ok_or_else(|| ApiError::NotFound(format!("certificate {id} not found")))?;
    auth.require_existing_write_tenant(Some(&tenant))?;
    Ok(Json(crate::dto::certificate_status_from_lifecycle(
        state
            .acme
            .operate(&tenant, &id, action, &state.directory()?)
            .await?,
    )))
}

async fn trust<const ORIGINS: bool>(
    State(state): State<Arc<CtrlApiState>>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<Json<TenantTrustBundle>, ApiError> {
    let store = state.hub.store();
    let auth = AuthContext::authenticate(&headers, store.as_ref()).await?;
    let tenant = TenantId::new(id);
    auth.require_read_entity_tenant(Some(&tenant))?;
    let scope = if ORIGINS {
        AuthorityScope::Origins(tenant.clone())
    } else {
        AuthorityScope::Sites(tenant.clone())
    };
    if store.get_authority(scope).await?.is_none() {
        return Err(ApiError::NotFound(format!(
            "authority unavailable for {tenant}"
        )));
    }
    let ca = state.hub.cluster_ca();
    let issuer = if ORIGINS {
        ca.origin_issuer(&tenant).await?
    } else {
        ca.site_issuer(&tenant).await?
    };
    let records = store.list_certificate_lifecycles(Some(&tenant)).await?;
    let now = time::OffsetDateTime::now_utc();
    let revoked = records
        .iter()
        .filter(|r| r.origin_pool().is_some() == ORIGINS)
        .flat_map(|r| r.state.revocations.values())
        .filter(|r| r.source == zilliax::Source::Private && r.expires > now.unix_timestamp());
    let crl_pem = issuer
        .crl(
            now_unix_ms(),
            revoked.map(|r| (r.serial.as_str(), r.requested_at)),
            now,
        )
        .map_err(nozdormu_ctrl_acme::AcmeError::from)?;
    Ok(Json(TenantTrustBundle {
        root_pem: issuer.root_pem().into(),
        crl_pem,
    }))
}
