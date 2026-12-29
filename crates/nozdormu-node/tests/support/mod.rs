use nozdormu_proto::NodeId;
use std::path::Path;
use time::OffsetDateTime;
use zilliax::{Algorithm, Authority, Bundle, Enrollment, Identity, Profile};

pub(crate) fn provision(state: &Path, node: &str) -> (String, Bundle) {
    let now = OffsetDateTime::now_utc();
    let ca = Authority::generate("WatchHub", Algorithm::MlDsa87, now).unwrap();
    let mut identity = Identity::new(Profile::Client)
        .with_uri(NodeId::new(node).identity_uri())
        .unwrap();
    identity.algorithm = Algorithm::MlDsa65;
    let req = Enrollment::prepare(&state.join("identity"), &identity).unwrap();
    req.stage(
        ca.issuer.sign(&identity, req.csr(), now).unwrap(),
        ca.root_pem(),
    )
    .unwrap();
    req.activate().unwrap();
    let mut server = Identity::server(["localhost", "127.0.0.1"]).unwrap();
    server.algorithm = Algorithm::MlDsa65;
    (
        ca.root_pem().to_owned(),
        ca.issuer.issue(&server, now).unwrap(),
    )
}
