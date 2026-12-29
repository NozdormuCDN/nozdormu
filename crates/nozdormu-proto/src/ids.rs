//! Strongly typed resource identifiers and monotonic configuration revision numbers.

use std::fmt;

use serde::{Deserialize, Serialize};

macro_rules! string_id {
    ($name:ident, $doc:literal) => {
        #[doc = $doc]
        #[derive(
            Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Default, Serialize, Deserialize,
        )]
        #[serde(transparent)]
        pub struct $name(pub String);

        impl $name {
            /// Wraps a string into this typed identifier.
            #[must_use]
            pub fn new(id: impl Into<String>) -> Self {
                Self(id.into())
            }

            /// Returns the identifier as a string slice.
            #[must_use]
            pub fn as_str(&self) -> &str {
                &self.0
            }

            /// Returns `true` if the underlying identifier string is empty.
            #[must_use]
            pub fn is_empty(&self) -> bool {
                self.0.is_empty()
            }

            /// Consumes the wrapper and returns the inner `String`.
            #[must_use]
            pub fn into_inner(self) -> String {
                self.0
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(&self.0)
            }
        }

        impl AsRef<str> for $name {
            fn as_ref(&self) -> &str {
                &self.0
            }
        }

        impl From<String> for $name {
            fn from(value: String) -> Self {
                Self(value)
            }
        }

        impl From<&str> for $name {
            fn from(value: &str) -> Self {
                Self(value.to_owned())
            }
        }
    };
}

string_id!(TenantId, "Unique identifier for a control-plane tenant.");
string_id!(SiteId, "Unique identifier for a CDN site.");
string_id!(NodeId, "Unique identifier for an enrolled edge node.");
impl NodeId {
    #[doc = "Prefix of the unique client URI in an agent certificate."]
    pub const URI_PREFIX: &'static str = "urn:nozdormu:node:";

    #[doc = "Canonical client certificate URI for this node."]
    #[must_use]
    pub fn identity_uri(&self) -> String {
        format!("{}{self}", Self::URI_PREFIX)
    }

    #[doc = "Check the enrollment and certificate recipient identifier grammar."]
    #[must_use]
    pub fn is_valid(&self) -> bool {
        let value = self.as_str();
        !value.is_empty()
            && value.len() <= 253
            && !matches!(value, "." | "..")
            && value
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    }
}

string_id!(CertId, "Unique identifier for a TLS certificate bundle.");
impl CertId {
    #[doc = "Stable identifier for an origin client in the tenant's private trust domain."]
    #[must_use]
    pub fn origin(tenant: &TenantId, pool: &UpstreamPoolId) -> Self {
        Self::new(format!("origin:{tenant}:{pool}"))
    }

    #[doc = "Client SAN required for a managed upstream binding."]
    #[must_use]
    pub fn origin_uri(tenant: &TenantId, pool: &UpstreamPoolId) -> String {
        format!("urn:nozdormu:{}", Self::origin(tenant, pool))
    }
}

string_id!(WafProfileId, "Unique identifier for a WAF rule profile.");
string_id!(
    UpstreamPoolId,
    "Unique identifier for an origin or shield upstream pool."
);
string_id!(
    DnsZoneId,
    "Unique identifier for an authoritative DNS zone."
);
string_id!(
    DnsRecordId,
    "Unique identifier for an authoritative DNS record."
);
string_id!(GslbPoolId, "Unique identifier for a GSLB routing pool.");

/// Monotonically increasing configuration revision assigned by the control plane.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default, Serialize, Deserialize,
)]
#[serde(transparent)]
pub struct Revision(pub u64);

impl Revision {
    /// Initial empty revision (`0`).
    pub const ZERO: Self = Self(0);

    /// Wraps a raw `u64` revision counter.
    #[must_use]
    pub const fn new(rev: u64) -> Self {
        Self(rev)
    }

    /// Returns the underlying `u64` revision number.
    #[must_use]
    pub const fn as_u64(self) -> u64 {
        self.0
    }

    /// Returns the next revision (`self + 1`), saturating on `u64::MAX`.
    #[must_use]
    pub const fn next(self) -> Self {
        Self(self.0.saturating_add(1))
    }

    /// Returns the next revision (`self + 1`), or `None` on overflow.
    #[must_use]
    pub const fn checked_next(self) -> Option<Self> {
        match self.0.checked_add(1) {
            Some(next) => Some(Self(next)),
            None => None,
        }
    }
}

impl fmt::Display for Revision {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

impl From<u64> for Revision {
    fn from(value: u64) -> Self {
        Self(value)
    }
}

impl From<Revision> for u64 {
    fn from(value: Revision) -> Self {
        value.0
    }
}
