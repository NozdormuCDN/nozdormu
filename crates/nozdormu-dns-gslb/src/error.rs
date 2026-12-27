//! Error types for the authoritative `DNS` zone engine, `GSLB` scheduler, and active `VIP` prober.

use nozdormu_dns_dnssec::DnssecError;
use nozdormu_dns_geo::GeoError;
use nozdormu_dns_wire::WireError;
use thiserror::Error;

/// Errors returned while validating, updating, or evaluating authoritative `DNS`/`GSLB` state.
#[derive(Debug, Error)]
pub enum GslbError {
    /// Wire-format domain name or `RDATA` error.
    #[error("wire error: {0}")]
    Wire(#[from] WireError),

    /// GeoIP / override radix trie error.
    #[error("geo engine error: {0}")]
    Geo(#[from] GeoError),

    /// `DNSSEC` key parsing or signing error.
    #[error("DNSSEC error: {0}")]
    Dnssec(#[from] DnssecError),

    /// A non-apex owner attempted to combine a `CNAME` record with another `RRTYPE`.
    #[error("invalid CNAME coexistence at '{owner}' in zone '{zone}' (RFC 1034 / RFC 1912)")]
    CnameCoexistence {
        /// Canonical zone origin.
        zone: String,
        /// Canonical owner domain name.
        owner: String,
    },

    /// A zone configuration contained invalid or incomplete fields.
    #[error("invalid zone '{origin}': {reason}")]
    InvalidZone {
        /// Zone origin string.
        origin: String,
        /// Validation failure reason.
        reason: String,
    },

    /// A record configuration could not be normalized or bound to its zone.
    #[error("invalid record '{record_id}' in zone '{zone_id}': {reason}")]
    InvalidRecord {
        /// Record identifier.
        record_id: String,
        /// Zone identifier.
        zone_id: String,
        /// Validation failure reason.
        reason: String,
    },

    /// A `DNSSEC` key material entry was invalid for its target zone.
    #[error("invalid DNSSEC key '{key_id}': {reason}")]
    InvalidDnssecKey {
        /// Canonical key identifier.
        key_id: String,
        /// Validation failure reason.
        reason: String,
    },

    /// Incremental delta event violated monotonic revision ordering.
    #[error("non-monotonic DNS revision event: current={current}, event={event}")]
    RevisionRegression {
        /// Currently applied cluster revision.
        current: u64,
        /// Incoming event revision.
        event: u64,
    },
}
