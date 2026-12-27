#![forbid(unsafe_code)]
//! Distributed `lers` ACME challenge solvers, certificate issuance, custom PEM validation,
//! and ARI / expiry renewal manager for NozdormuCDN.

pub mod error;
pub mod manager;
pub mod solvers;
pub mod transport;

pub use error::AcmeError;
pub use lers::crypto::KeyAlgorithm;
pub use lers::dns::ZoneLocator;
pub use lers::proto::{ChallengeType, SubjectId};
pub use manager::{
    AcmeManager, AcmeManagerConfig, IssuedCertRecord, RenewalCheckReport, RenewalLoopHandle,
    detect_cert_key_algorithm_from_pem, parse_key_algorithm,
};
pub use solvers::{ClusterHttp01Solver, ClusterTlsAlpn01Solver, SelfHostedDns01Solver};
pub use transport::PqcReqwestTransport;
