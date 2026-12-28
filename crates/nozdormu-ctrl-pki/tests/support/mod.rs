use nozdormu_ctrl_pki::ClusterCa;
use nozdormu_proto::{EnrollRequest, NodeCsr, NodeId, NodeRole, SecretText};
use zilliax::{Identity, Profile, SigningRequest};

pub(crate) fn prepare(
    ca: &ClusterCa,
    id: &NodeId,
    role: NodeRole,
    token: &str,
) -> (EnrollRequest, SecretText) {
    let mut identity = Identity::new(Profile::Client)
        .with_uri(id.identity_uri())
        .unwrap();
    identity.algorithm = ca.node_algorithm();
    let signing = SigningRequest::new(&identity).unwrap();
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
