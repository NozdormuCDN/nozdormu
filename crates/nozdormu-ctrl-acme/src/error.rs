//! Error types returned by `nozdormu-ctrl-acme`.

use lers::core::{CoreError, HttpError, IssueError, RenewError};
use lers::crypto::CryptoError;
use lers::proto::ProtoError;
use lers::storage::StorageError;
use nozdormu_ctrl_hub::HubError;
use nozdormu_ctrl_store::StoreError;
use thiserror::Error;

/// Errors raised by [`AcmeManager`](crate::AcmeManager) and distributed challenge solvers.
#[derive(Debug, Error)]
pub enum AcmeError {
    #[doc = "A lifecycle, issuance or verification failure."]
    #[error(transparent)]
    Lifecycle(#[from] zilliax::Error),
    #[doc = "The tenant lacks a grant for this identity."]
    #[error("certificate issuance is not authorized for {0}")]
    Unauthorized(String),
    /// Control-plane store error.
    #[error(transparent)]
    Store(#[from] StoreError),

    #[doc = "The private signing service could not load the tenant authority."]
    #[error("private authority unavailable: {0}")]
    Authority(String),
    #[error(transparent)]
    #[doc = "Challenge dispatch or publication failed."]
    Hub(#[from] HubError),

    /// `lers` HTTP transport setup or request error.
    #[error(transparent)]
    Http(#[from] HttpError),

    /// `lers` core ACME client error.
    #[error(transparent)]
    Core(#[from] CoreError),

    /// `lers` certificate issuance error.
    #[error(transparent)]
    Issue(#[from] IssueError),

    /// `lers` renewal error.
    #[error(transparent)]
    Renew(#[from] RenewError),

    /// `lers` cryptographic validation or signing error.
    #[error(transparent)]
    Crypto(#[from] CryptoError),

    /// `lers` storage error.
    #[error(transparent)]
    Storage(#[from] StorageError),

    /// `lers` protocol identifier or primitive error.
    #[error(transparent)]
    Proto(#[from] ProtoError),

    /// Invalid or malformed X.509 certificate PEM/DER input.
    #[error("invalid X.509 certificate: {0}")]
    InvalidCertificate(String),

    /// Invalid input parameters (e.g. empty subject list).
    #[error("invalid ACME input: {0}")]
    InvalidInput(String),

    /// Requested ACME challenge type is not configured or supported.
    #[error("unsupported or unconfigured ACME challenge type `{0}`")]
    UnsupportedChallenge(String),
}
