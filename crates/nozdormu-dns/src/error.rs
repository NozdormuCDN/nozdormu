//! Errors returned by the `nozdormu-dns` daemon and configuration loader.

use std::path::PathBuf;

use thiserror::Error;

/// Error returned by `nozdormu-dns` configuration, runtime startup, and shutdown operations.
#[derive(Debug, Error)]
pub enum DnsError {
    #[doc = "Resolver certificate lifecycle error."]
    #[error("resolver identity: {0}")]
    Identity(#[from] zilliax::Error),
    /// Invalid or incomplete configuration.
    #[error("configuration error: {0}")]
    Config(String),

    /// Filesystem I/O error with associated path.
    #[error("I/O error at {path}: {source}")]
    IoPath {
        /// Path involved in the I/O operation.
        path: PathBuf,
        /// Underlying I/O error.
        source: std::io::Error,
    },

    /// General I/O error.
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    /// `TOML` configuration parse error.
    #[error("TOML parse error: {0}")]
    Toml(#[from] toml::de::Error),

    /// `GeoIP` / `MMDB` / `Radix` error.
    #[error("GeoIP error: {0}")]
    Geo(#[from] nozdormu_dns_geo::GeoError),

    /// `DNSSEC` key loading or signing error.
    #[error("DNSSEC error: {0}")]
    Dnssec(#[from] nozdormu_dns_dnssec::DnssecError),

    /// `GSLB` / authoritative engine compilation error.
    #[error("GSLB engine error: {0}")]
    Gslb(#[from] nozdormu_dns_gslb::GslbError),

    /// Multi-protocol `DNS` server error.
    #[error("DNS server error: {0}")]
    Server(#[from] nozdormu_dns_server::ServerError),

    /// Cluster `DNS` agent error.
    #[error("DNS agent error: {0}")]
    Agent(#[from] nozdormu_dns_agent::AgentError),
}
