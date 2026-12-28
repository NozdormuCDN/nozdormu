//! Error types and HTTP JSON error responses for [`nozdormu-ctrl-api`](crate).

use axum::Json;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use nozdormu_ctrl_acme::AcmeError;
use nozdormu_ctrl_hub::HubError;
use nozdormu_ctrl_pki::PkiError;
use nozdormu_ctrl_store::StoreError;
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Error returned by [`CtrlApiServer`](crate::CtrlApiServer) setup and request handlers.
#[derive(Debug, Error)]
pub enum ApiError {
    /// Missing or invalid bearer token.
    #[error("unauthorized: {0}")]
    Unauthorized(String),

    /// Authenticated token lacks required RBAC permissions or tenant scope.
    #[error("forbidden: {0}")]
    Forbidden(String),

    /// Requested resource does not exist.
    #[error("not found: {0}")]
    NotFound(String),

    /// Invalid request payload or parameters.
    #[error("bad request: {0}")]
    BadRequest(String),

    /// Resource conflict.
    #[error("conflict: {0}")]
    Conflict(String),

    /// Control-plane store error.
    #[error("store error: {0}")]
    Store(#[from] StoreError),

    /// Cluster PKI error.
    #[error("pki error: {0}")]
    Pki(#[from] PkiError),

    /// `WatchHub` error.
    #[error("hub error: {0}")]
    Hub(#[from] HubError),

    /// ACME manager error.
    #[error("acme error: {0}")]
    Acme(#[from] AcmeError),

    /// TLS configuration or certificate parsing error.
    #[error("TLS error: {0}")]
    Tls(String),

    /// I/O error binding or serving TCP listeners.
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

/// JSON body returned for error responses.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApiErrorBody {
    /// Machine-readable error code.
    pub code: String,
    /// Human-readable error message.
    pub error: String,
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let (status, code) = match &self {
            Self::Unauthorized(_) => (StatusCode::UNAUTHORIZED, "unauthorized"),
            Self::Forbidden(_) => (StatusCode::FORBIDDEN, "forbidden"),
            Self::NotFound(_) => (StatusCode::NOT_FOUND, "not_found"),
            Self::BadRequest(_) => (StatusCode::BAD_REQUEST, "bad_request"),
            Self::Conflict(_) => (StatusCode::CONFLICT, "conflict"),
            Self::Store(err) => match err {
                StoreError::Conflict => (StatusCode::CONFLICT, "revision_conflict"),
                StoreError::InvalidInput(_) => (StatusCode::BAD_REQUEST, "invalid_input"),
                StoreError::CapacityLimit(_) => {
                    (StatusCode::PAYLOAD_TOO_LARGE, "capacity_limit_exceeded")
                }
                StoreError::MigrationBlocked(_) => (StatusCode::CONFLICT, "migration_blocked"),
                _ => (StatusCode::INTERNAL_SERVER_ERROR, "store_error"),
            },
            Self::Pki(err) => match err {
                PkiError::NodeNotEnrolled(_) => (StatusCode::NOT_FOUND, "node_not_enrolled"),
                PkiError::InvalidNodeId(_) => (StatusCode::BAD_REQUEST, "invalid_node_id"),
                _ => (StatusCode::INTERNAL_SERVER_ERROR, "pki_error"),
            },
            Self::Hub(err) => match err {
                HubError::Store(StoreError::Conflict) => {
                    (StatusCode::CONFLICT, "stale_node_certificate")
                }
                HubError::Pki(PkiError::NodeNotEnrolled(_)) => {
                    (StatusCode::NOT_FOUND, "node_not_enrolled")
                }
                HubError::Pki(PkiError::InvalidNodeId(_)) => {
                    (StatusCode::BAD_REQUEST, "invalid_node_id")
                }
                _ => (StatusCode::INTERNAL_SERVER_ERROR, "hub_error"),
            },
            Self::Acme(err) => match err {
                AcmeError::Unauthorized(_) => (StatusCode::FORBIDDEN, "unauthorized_identity"),
                AcmeError::Lifecycle(zilliax::Error::Policy(_) | zilliax::Error::Invalid(_)) => {
                    (StatusCode::BAD_REQUEST, "invalid_certificate_operation")
                }
                AcmeError::Lifecycle(zilliax::Error::Missing(_)) => {
                    (StatusCode::NOT_FOUND, "missing_certificate")
                }
                AcmeError::Lifecycle(
                    zilliax::Error::Busy | zilliax::Error::Conflict | zilliax::Error::Uncertain(_),
                )
                | AcmeError::Store(StoreError::Conflict) => {
                    (StatusCode::CONFLICT, "revision_conflict")
                }
                AcmeError::InvalidInput(_)
                | AcmeError::InvalidCertificate(_)
                | AcmeError::UnsupportedChallenge(_)
                | AcmeError::Crypto(_)
                | AcmeError::Proto(_) => (StatusCode::BAD_REQUEST, "acme_bad_request"),
                _ => (StatusCode::BAD_GATEWAY, "acme_error"),
            },
            Self::Tls(_) | Self::Io(_) => (StatusCode::INTERNAL_SERVER_ERROR, "internal_error"),
        };

        let body = ApiErrorBody {
            code: code.to_owned(),
            error: self.to_string(),
        };
        (status, Json(body)).into_response()
    }
}
