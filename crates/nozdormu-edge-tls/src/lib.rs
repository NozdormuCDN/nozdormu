#![forbid(unsafe_code)]
//! SNI / wildcard / IP TLS certificate routing and ACME challenge ingress state for
//! `nozdormu-edge`.
//!
//! - [`SniCertRouter`] stores an atomically swappable [`CertRoutingTable`] in an `ArcSwap`
//!   supporting exact SNI matches, single-label wildcard (`*.example.com`) matches, IP certificate
//!   lookups, and an optional fallback certificate.

mod error;
mod ingress;
mod pem;
mod router;

pub use error::TlsError;
pub use ingress::{TlsIngressState, edge_ingress_provider};
pub use pem::{certified_key_from_pem, certified_key_from_pem_strs};
pub use router::{CertRoutingTable, Deployment, SniCertRouter};
pub use tokio_rustls::server::TlsStream;
pub use zilliax::probe::{ServingListeners, ServingProbe};
