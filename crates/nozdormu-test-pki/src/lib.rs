#![doc = "Isolated certificate authorities for transport tests and benchmarks."]
#![allow(clippy::expect_used)]

use nozdormu_proto::{EnrollRequest, NodeCsr, NodeId, NodeRole, SecretText};
use rustls_pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject as _};
use time::OffsetDateTime;
pub use zilliax::Algorithm;
use zilliax::{Authority, Bundle, Identity, Issuer, Profile, SigningRequest};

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
    server_with(names, Algorithm::P256)
}

#[doc = "Issue a server with an explicit signing algorithm and a fresh authority."]
#[doc = "# Panics"]
#[doc = "Panics if a name is invalid or issuance fails."]
pub fn server_with(
    names: impl IntoIterator<Item = impl AsRef<str>>,
    algorithm: Algorithm,
) -> (Bundle, String) {
    let issuer = issuer();
    let mut identity = Identity::server(names).expect("test server names");
    identity.algorithm = algorithm;
    let leaf = issuer
        .issue(&identity, OffsetDateTime::now_utc())
        .expect("test server certificate");
    (leaf, issuer.root_pem().to_owned())
}

#[doc = "Return the chain PEM, key PEM and DER leaf for handshake selection assertions."]
#[doc = "# Panics"]
#[doc = "Panics on invalid input or failed issuance."]
#[must_use]
pub fn server_leaf(san: &str, algorithm: Algorithm) -> (String, String, CertificateDer<'static>) {
    let (server, _) = server_with([san], algorithm);
    let chain = server.chain.pem();
    let leaf = CertificateDer::from_pem_slice(chain.as_bytes()).expect("test leaf");
    (chain.to_owned(), server.key_pem().to_owned(), leaf)
}

#[doc = "Server credentials and the independent trust anchor for a TLS client."]
pub struct ServerDer {
    #[doc = "Server certificate followed by its intermediate issuer."]
    pub chain: Vec<CertificateDer<'static>>,
    #[doc = "Leaf private key."]
    pub key: PrivateKeyDer<'static>,
    #[doc = "Client trust anchor."]
    pub root: CertificateDer<'static>,
}

impl ServerDer {
    #[doc = "Create a server with the supplied subject alternative names."]
    #[doc = "# Panics"]
    #[doc = "Panics on invalid names, generation or decoding errors."]
    pub fn new(names: impl IntoIterator<Item = impl AsRef<str>>) -> Self {
        let (server, ca) = server(names);
        Self {
            chain: server.chain.der().expect("test chain"),
            key: PrivateKeyDer::from_pem_slice(server.key_pem().as_bytes()).expect("test key"),
            root: CertificateDer::from_pem_slice(ca.as_bytes()).expect("test CA"),
        }
    }
}

#[doc = "Generate a node-owned key and a signed request for a role-bound join token."]
#[doc = "# Panics"]
#[doc = "Panics on an invalid node identity or failed request generation."]
#[must_use]
pub fn enrollment(
    algorithm: Algorithm,
    id: &NodeId,
    role: NodeRole,
    token: &str,
) -> (EnrollRequest, SecretText) {
    let mut identity = Identity::new(Profile::Client)
        .with_uri(id.identity_uri())
        .expect("node URI");
    identity.algorithm = algorithm;
    let signing = SigningRequest::new(&identity).expect("node CSR");
    let key = SecretText::new(signing.key_pem());
    (
        EnrollRequest {
            request: NodeCsr {
                node_id: id.clone(),
                role,
                operation: zilliax::fingerprint(signing.csr.as_bytes()),
                csr_pem: signing.csr,
            },
            join_token: SecretText::new(token),
        },
        key,
    )
}
