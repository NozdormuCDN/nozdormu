#![forbid(unsafe_code)]
//! SNI / wildcard / IP TLS certificate routing and ACME challenge ingress state for
//! `nozdormu-edge`.
//!
//! - [`SniCertRouter`] stores an atomically swappable [`CertRoutingTable`] in an `ArcSwap`
//!   supporting exact SNI matches, single-label wildcard (`*.example.com`) matches, IP certificate
//!   lookups, and an optional fallback certificate.
//! - [`TlsIngressState`] wraps [`SniCertRouter`] inside [`lers::solver::AcmeResolvesServerCert`],
//!   binds `rustls::ServerConfig` exclusively to `aws-lc-rs` via [`nozdormu_proto::tls`],
//!   and manages HTTP-01 and TLS-ALPN-01 [`ChallengeLease`](lers::solver::ChallengeLease) lifecycles.

mod error;
mod ingress;
mod pem;
mod probe;
mod router;

pub use error::TlsError;
pub use ingress::TlsIngressState;
pub use pem::{certified_key_from_pem, certified_key_from_pem_strs};
pub use probe::{ServingListeners, ServingProbe, VerifiedEndpoint};
pub use router::{CertRoutingTable, Deployment, SniCertRouter};
pub use tokio_rustls::server::TlsStream;
