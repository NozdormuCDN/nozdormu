use crate::auth::AuthContext;
use crate::dto::{CreateJoinTokenRequest, CreateJoinTokenResponse, RenewNodeCertResponse};
use crate::error::ApiError;
use crate::server::CtrlApiState;
use axum::{
    Json, Router,
    extract::{Path, State},
    http::HeaderMap,
    routing::{delete, get, post},
};
use nozdormu_proto::{NodeId, NodeStatusDto};
use std::sync::Arc;

pub(super) fn router() -> Router<Arc<CtrlApiState>> {
    Router::new()
        .route("/api/v1/nodes/join-tokens", post(create_join_token))
        .route("/api/v1/nodes", get(list_nodes))
        .route("/api/v1/nodes/{id}/renew-cert", post(renew_node_cert))
        .route(
            "/api/v1/nodes/{id}/certs/{fingerprint}",
            delete(revoke_node_cert),
        )
}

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
        .issue_join_token(req.node_id, req.role, ttl_secs)
        .await?;
    Ok(Json(CreateJoinTokenResponse {
        info: issued.info,
        join_token: issued.raw_token,
    }))
}

async fn list_nodes(
    State(state): State<Arc<CtrlApiState>>,
    headers: HeaderMap,
) -> Result<Json<Vec<NodeStatusDto>>, ApiError> {
    let auth = AuthContext::authenticate(&headers, state.hub.store().as_ref()).await?;
    auth.require_admin()?;
    let mut nodes = state.hub.store().list_nodes().await?;
    for node in &mut nodes {
        node.connected = !node.certificate_revoked
            && (state.hub.is_node_connected(&node.node_id).await
                || state.hub.is_dns_node_connected(&node.node_id).await);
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
    state.hub.renew_node_cert(&node_id).await?;
    Ok(Json(RenewNodeCertResponse {
        node_id,
        renewal_requested: true,
    }))
}

// ── Telemetry & WAF Audit ────────────────────────────────────────────────────

async fn revoke_node_cert(
    State(state): State<Arc<CtrlApiState>>,
    headers: HeaderMap,
    Path((id, fingerprint)): Path<(String, String)>,
) -> Result<Json<NodeStatusDto>, ApiError> {
    let auth = AuthContext::authenticate(&headers, state.hub.store().as_ref()).await?;
    auth.require_admin()?;
    Ok(Json(
        state
            .hub
            .revoke_node_cert(&NodeId::new(id), fingerprint)
            .await?,
    ))
}
