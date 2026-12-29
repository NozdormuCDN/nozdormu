#![forbid(unsafe_code)]
//! Distributed `lers` ACME challenge solvers, certificate issuance, custom PEM validation,
//! and ARI / expiry renewal manager for NozdormuCDN.

pub mod error;
pub mod manager;
pub mod solvers;
pub mod transport;

pub use error::AcmeError;
pub use lers::crypto::KeyAlgorithm;
mod delegation;
pub use delegation::ZoneLocator;
pub use lers::proto::{ChallengeType, SubjectId};
pub use manager::{
    AcmeManager, AcmeManagerConfig, CertificateAction, CertificateOrder, IssuedCertRecord,
    RenewalCheckReport, RenewalLoopHandle, SiteHttps, detect_cert_key_algorithm_from_pem,
    parse_key_algorithm,
};
pub use solvers::{ClusterHttp01Solver, ClusterTlsAlpn01Solver, SelfHostedDns01Solver};
pub use transport::PqcReqwestTransport;

#[doc = "Validate administrative domain grants and recipient identifiers."]
#[doc = "# Errors"]
#[doc = "Rejects noncanonical grants or invalid target identifiers."]
pub fn validate_policy(policy: &nozdormu_proto::CertificatePolicy) -> Result<(), AcmeError> {
    for name in &policy.domains {
        if name.starts_with("*.") || zilliax::normalize_name(name).as_ref().ok() != Some(name) {
            return Err(AcmeError::InvalidInput(format!(
                "expected a canonical domain or IP grant, got {name}"
            )));
        }
    }
    if policy.targets.as_ref().is_some_and(|targets| {
        targets
            .iter()
            .any(|name| !nozdormu_proto::NodeId::from(name.as_str()).is_valid())
    }) {
        return Err(AcmeError::InvalidInput("invalid target node".into()));
    }
    Ok(())
}
