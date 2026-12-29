#![doc = "Isolated certificate authorities for transport tests and benchmarks."]
#![allow(clippy::expect_used)]

use time::OffsetDateTime;
use zilliax::{Algorithm, Authority, Bundle, Identity, Issuer};

#[doc = "Create an independent signing domain for a test."]
#[doc = "# Panics"]
#[doc = "Panics if key generation or issuer setup fails."]
#[must_use]
pub fn issuer() -> Issuer {
    Authority::generate("Nozdormu test", Algorithm::P256, OffsetDateTime::now_utc())
        .expect("test authority")
        .issuer
}

#[doc = "Issue a server identity together with its public trust root."]
#[doc = "# Panics"]
#[doc = "Panics if a name is invalid or issuance fails."]
pub fn server(names: impl IntoIterator<Item = impl AsRef<str>>) -> (Bundle, String) {
    let issuer = issuer();
    let identity = Identity::server(names).expect("test server names");
    let leaf = issuer
        .issue(&identity, OffsetDateTime::now_utc())
        .expect("test server certificate");
    (leaf, issuer.root_pem().to_owned())
}
