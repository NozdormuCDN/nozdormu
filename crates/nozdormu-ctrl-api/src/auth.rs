//! Bearer token authentication and multi-tenant RBAC enforcement.

use axum::http::HeaderMap;
use axum::http::header::AUTHORIZATION;
use nozdormu_ctrl_store::{CtrlStore, now_unix_ms};
use nozdormu_proto::{ApiTokenDto, ApiTokenRole, TenantId};

use crate::error::ApiError;

/// Authenticated API caller context extracted from `Authorization: Bearer <token>`.
#[derive(Debug, Clone)]
pub struct AuthContext {
    /// Verified API token metadata.
    pub token: ApiTokenDto,
}

impl AuthContext {
    /// Extracts and verifies the Bearer token from `headers` against `store`.
    ///
    /// # Errors
    ///
    /// Returns [`ApiError::Unauthorized`] if the header is missing, malformed, unknown,
    /// revoked, or expired.
    pub async fn authenticate(
        headers: &HeaderMap,
        store: &dyn CtrlStore,
    ) -> Result<Self, ApiError> {
        let raw_header = headers
            .get(AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .ok_or_else(|| ApiError::Unauthorized("missing Authorization header".to_owned()))?;

        let raw_token = extract_bearer_token(raw_header).ok_or_else(|| {
            ApiError::Unauthorized("Authorization header must use Bearer scheme".to_owned())
        })?;
        if raw_token.is_empty() {
            return Err(ApiError::Unauthorized("empty bearer token".to_owned()));
        }

        let verified = store
            .verify_token(raw_token, now_unix_ms())
            .await?
            .ok_or_else(|| {
                ApiError::Unauthorized("invalid, revoked, or expired bearer token".to_owned())
            })?;

        if verified.role == ApiTokenRole::TenantOperator && verified.tenant_id.is_none() {
            return Err(ApiError::Forbidden(
                "TenantOperator token is missing tenant scope".to_owned(),
            ));
        }

        Ok(Self { token: verified })
    }

    /// Requires [`ApiTokenRole::Admin`].
    ///
    /// # Errors
    ///
    /// Returns [`ApiError::Forbidden`] if the caller is not an `Admin`.
    pub fn require_admin(&self) -> Result<(), ApiError> {
        if self.token.role == ApiTokenRole::Admin {
            Ok(())
        } else {
            Err(ApiError::Forbidden(
                "admin privileges required for this endpoint".to_owned(),
            ))
        }
    }

    /// Validates write access to a tenant-owned resource and returns the resolved [`TenantId`].
    ///
    /// # Errors
    ///
    /// Returns [`ApiError::Forbidden`] for `ReadOnly` callers or cross-tenant writes, and
    /// [`ApiError::BadRequest`] if an `Admin` omits `tenant_id`.
    pub fn resolve_write_tenant(&self, requested: Option<&TenantId>) -> Result<TenantId, ApiError> {
        match self.token.role {
            ApiTokenRole::Admin => {
                let tid = requested.ok_or_else(|| {
                    ApiError::BadRequest("tenant_id is required for admin writes".to_owned())
                })?;
                if tid.is_empty() {
                    return Err(ApiError::BadRequest(
                        "tenant_id must not be empty".to_owned(),
                    ));
                }
                Ok(tid.clone())
            }
            ApiTokenRole::TenantOperator => {
                let own = self.token.tenant_id.as_ref().ok_or_else(|| {
                    ApiError::Forbidden("TenantOperator token lacks tenant scope".to_owned())
                })?;
                if let Some(req_tid) = requested
                    && req_tid != own
                {
                    return Err(ApiError::Forbidden(format!(
                        "token scoped to tenant `{own}` cannot modify tenant `{req_tid}`"
                    )));
                }
                Ok(own.clone())
            }
            ApiTokenRole::ReadOnly => Err(ApiError::Forbidden(
                "read-only token cannot perform write operations".to_owned(),
            )),
        }
    }

    /// Validates write/delete access against an already-stored resource's owning tenant.
    ///
    /// # Errors
    ///
    /// Returns [`ApiError::Forbidden`] if a `ReadOnly` token or another tenant's operator attempts
    /// to mutate or delete the resource.
    pub fn require_existing_write_tenant(
        &self,
        existing_tenant: Option<&TenantId>,
    ) -> Result<(), ApiError> {
        match self.token.role {
            ApiTokenRole::Admin => Ok(()),
            ApiTokenRole::TenantOperator => {
                let own = self.token.tenant_id.as_ref().ok_or_else(|| {
                    ApiError::Forbidden("TenantOperator token lacks tenant scope".to_owned())
                })?;
                if existing_tenant == Some(own) {
                    Ok(())
                } else {
                    Err(ApiError::Forbidden(format!(
                        "token scoped to tenant `{own}` cannot mutate resource owned by another tenant"
                    )))
                }
            }
            ApiTokenRole::ReadOnly => Err(ApiError::Forbidden(
                "read-only token cannot perform write operations".to_owned(),
            )),
        }
    }

    /// Resolves the effective tenant filter for list/query endpoints.
    ///
    /// # Errors
    ///
    /// Returns [`ApiError::Forbidden`] if a tenant-scoped token explicitly queries a different
    /// tenant.
    pub fn resolve_read_tenant_filter(
        &self,
        requested: Option<&TenantId>,
    ) -> Result<Option<TenantId>, ApiError> {
        match self.token.role {
            ApiTokenRole::Admin => Ok(requested.cloned()),
            ApiTokenRole::TenantOperator | ApiTokenRole::ReadOnly => {
                if let Some(own) = &self.token.tenant_id {
                    if let Some(req_tid) = requested
                        && req_tid != own
                    {
                        return Err(ApiError::Forbidden(format!(
                            "token scoped to tenant `{own}` cannot read tenant `{req_tid}`"
                        )));
                    }
                    Ok(Some(own.clone()))
                } else if self.token.role == ApiTokenRole::TenantOperator {
                    Err(ApiError::Forbidden(
                        "TenantOperator token lacks tenant scope".to_owned(),
                    ))
                } else {
                    Ok(requested.cloned())
                }
            }
        }
    }

    /// Validates read access to a single resource owned by `entity_tenant`.
    ///
    /// # Errors
    ///
    /// Returns [`ApiError::Forbidden`] if the caller is scoped to a different tenant.
    pub fn require_read_entity_tenant(
        &self,
        entity_tenant: Option<&TenantId>,
    ) -> Result<(), ApiError> {
        match self.token.role {
            ApiTokenRole::Admin => Ok(()),
            ApiTokenRole::TenantOperator | ApiTokenRole::ReadOnly => {
                if let Some(own) = &self.token.tenant_id {
                    if entity_tenant == Some(own) {
                        Ok(())
                    } else {
                        Err(ApiError::Forbidden(format!(
                            "token scoped to tenant `{own}` cannot access resource owned by another tenant"
                        )))
                    }
                } else if self.token.role == ApiTokenRole::TenantOperator {
                    Err(ApiError::Forbidden(
                        "TenantOperator token lacks tenant scope".to_owned(),
                    ))
                } else {
                    Ok(())
                }
            }
        }
    }
}

fn extract_bearer_token(header: &str) -> Option<&str> {
    let trimmed = header.trim();
    let (scheme, token) = trimmed.split_once(' ')?;
    if scheme.eq_ignore_ascii_case("bearer") {
        Some(token.trim())
    } else {
        None
    }
}
