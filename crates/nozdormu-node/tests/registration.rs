#![doc = "Restart and rotation contract for host-backed node registrations."]
use nozdormu_node::{CredentialKind, NodeRequest, Registration};
use nozdormu_proto::{NodeCsr, NodeId, NodeRole};
use std::sync::Arc;
use time::OffsetDateTime;
use zilliax::{Algorithm, Authority, Chain, Identity, Profile, SigningRequest};

#[test]
fn restart_keeps_one_signed_request_and_fences_the_replaced_connection()
-> Result<(), Box<dyn std::error::Error>> {
    let id = NodeId::new("gateway-1");
    let identity = Identity::new(Profile::Client).with_uri(id.identity_uri())?;
    let signer = Arc::new(
        Authority::generate("gateway", Algorithm::P256, OffsetDateTime::now_utc())?.issuer,
    );
    let csr = SigningRequest::new(&identity)?;
    let request = |op: &str, pem: &str| {
        NodeRequest::from_csr(
            NodeCsr {
                node_id: id.clone(),
                role: NodeRole::Edge,
                operation: op.into(),
                csr_pem: pem.into(),
            },
            signer.clone(),
            identity.algorithm,
            86400,
            CredentialKind::Agent,
        )
    };
    let first = Registration::enroll("pod-uid".into(), request("init", &csr.csr)?)?;
    let mut state: Registration = serde_json::from_slice(&serde_json::to_vec(&first)?)?;
    let leaf = Chain::from_pem(&state.active().chain_pem)?.der()?;
    assert_eq!(CredentialKind::Agent.authenticated_node(&leaf[0])?, id);
    assert!(
        state
            .replay("different", &request("init", &csr.csr)?)
            .is_none()
    );
    assert_eq!(
        state.replay("pod-uid", &request("init", &csr.csr)?),
        Some(first.active())
    );
    let next = SigningRequest::new(&identity)?;
    let active = &first.active().fingerprint;
    assert!(state.stage(active, request("renew", &csr.csr)?).is_err());
    let candidate = state.stage(active, request("renew", &next.csr)?)?;
    assert!(!state.authorize(&candidate.fingerprint, false)?);
    let mut restored: Registration = serde_json::from_slice(&serde_json::to_vec(&state)?)?;
    assert_eq!(
        restored.stage(active, request("renew", &next.csr)?)?,
        candidate
    );
    assert!(restored.authorize(&candidate.fingerprint, true)?);
    assert!(restored.authorize(active, true).is_err());
    assert!(
        restored
            .replay("pod-uid", &request("init", &csr.csr)?)
            .is_none()
    );
    Ok(())
}
