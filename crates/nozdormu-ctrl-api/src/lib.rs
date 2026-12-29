#![forbid(unsafe_code)]
//! REST JSON control-plane API with Bearer RBAC enforcement (`Admin`, `TenantOperator`,
//! `ReadOnly`), TLS (`tokio-rustls` + `aws-lc-rs`) and plaintext TCP support, and automatic
//! `WatchHub` revision notifications for NozdormuCDN.

pub mod auth;
pub mod dto;
pub mod error;
pub mod routes;
pub mod server;

pub use auth::AuthContext;
pub use error::{ApiError, ApiErrorBody};
pub use server::{
    AcmeOps, ApiFuture, ApiTls, ApiTlsIdentity, CtrlApiConfig, CtrlApiServer, CtrlApiServerHandle,
};
