#![doc = "Transactional agent enrollment and rotation contracts."]
#![allow(clippy::too_many_lines, clippy::similar_names)]
use nozdormu_ctrl_store::{
    CreateJoinToken, CtrlStore, NodeRequest, NodeUpdate, RedbCtrlStore, StoreError, sha256_bytes,
};
use nozdormu_proto::{NodeId, NodeRole, Revision};
use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};
use time::OffsetDateTime;
use zilliax::{Algorithm, Authority, Identity, Profile, SigningRequest};

async fn exercise(
    store: &dyn CtrlStore,
    second: &dyn CtrlStore,
) -> Result<(), Box<dyn std::error::Error>> {
    let id = NodeId::new("edge-1");
    let now = OffsetDateTime::now_utc();
    let ca = Authority::generate("control", Algorithm::P256, now)?;
    let scope = nozdormu_ctrl_store::AuthorityScope::Cluster;
    let cipher = nozdormu_ctrl_store::EnvelopeCipher::new(1, [1; 32])?;
    let state = nozdormu_ctrl_store::AuthorityState {
        current: scope.seal_authority(&ca, &cipher)?,
        overlap: None,
    };
    store
        .exchange_authority(scope.clone(), None, state.clone())
        .await?;
    let issuer = Arc::new(ca.issuer);
    let identity = Identity::new(Profile::Client).with_uri("urn:nozdormu:node:edge-1")?;
    let first = SigningRequest::new(&identity)?;
    let replacement = SigningRequest::new(&identity)?;
    let calls = Arc::new(AtomicUsize::new(0));
    let request = |role, op: &str, csr: &str| {
        let identity = identity.clone();
        let count = calls.clone();
        NodeRequest::new(
            role,
            op.to_owned(),
            csr.to_owned(),
            issuer.clone(),
            move |signer, pem| {
                count.fetch_add(1, Ordering::SeqCst);
                signer.sign(&identity, pem, now)
            },
        )
    };
    let token_sha256 = sha256_bytes(b"one-use");
    store
        .create_join_token(CreateJoinToken {
            token_id: "join-a".into(),
            token_sha256,
            role: NodeRole::Edge,
            node_id: Some(id.clone()),
            created_at_ms: 1_000,
            expires_at_ms: 10_000,
        })
        .await?;
    let enroll = |role, op, csr: &str, now_ms| NodeUpdate::Enroll {
        token_sha256,
        now_ms,
        request: request(role, op, csr),
    };
    let original = || enroll(NodeRole::Edge, "original", &first.csr, 2_000);
    assert!(matches!(
        store.update_node(&NodeId::new("other"), original()).await,
        Err(StoreError::JoinTokenNodeMismatch { .. })
    ));
    assert!(matches!(
        store
            .update_node(&id, enroll(NodeRole::Edge, "original", &first.csr, 10_001))
            .await,
        Err(StoreError::JoinTokenExpired)
    ));
    assert!(
        store
            .update_node(&id, enroll(NodeRole::Dns, "original", &first.csr, 2_000))
            .await
            .is_err()
    );
    assert_eq!(calls.load(Ordering::SeqCst), 0);
    assert!(
        store
            .update_node(&id, enroll(NodeRole::Edge, "original", "bad-csr", 2_000))
            .await
            .is_err()
    );
    assert!(!store.list_join_tokens().await?[0].consumed);
    assert!(store.get_node(&id).await?.is_none());
    let changed = nozdormu_ctrl_store::AuthorityState {
        current: scope.seal_authority(
            &Authority::generate("other", Algorithm::P256, now)?,
            &cipher,
        )?,
        overlap: None,
    };
    second
        .exchange_authority(scope.clone(), Some(state.clone()), changed.clone())
        .await?;
    assert!(matches!(
        store.update_node(&id, original()).await,
        Err(StoreError::Conflict)
    ));
    assert!(!store.list_join_tokens().await?[0].consumed);
    second
        .exchange_authority(scope, Some(changed), state)
        .await?;
    let (a, b) = tokio::join!(
        store.update_node(&id, original()),
        second.update_node(&id, original())
    );
    let issued = a?.ok_or("missing issuance")?;
    assert_eq!(b?.as_ref(), Some(&issued));
    assert_eq!(calls.load(Ordering::SeqCst), 2);
    assert!(store.list_join_tokens().await?[0].consumed);
    for replay in [
        enroll(NodeRole::Edge, "original", &replacement.csr, 2_500),
        enroll(NodeRole::Edge, "other", &first.csr, 2_500),
    ] {
        assert!(matches!(
            store.update_node(&id, replay).await,
            Err(StoreError::JoinTokenAlreadyUsed)
        ));
    }
    let auth = |role, fp: &str, confirm| NodeUpdate::Authorize {
        role,
        fingerprint: fp.to_owned(),
        confirm,
    };
    assert!(
        store
            .update_node(&id, auth(NodeRole::Dns, &issued.fingerprint, true))
            .await
            .is_err()
    );
    second.update_node(&id, NodeUpdate::RequestRotation).await?;
    let mut status = store.get_node(&id).await?.ok_or("missing enrollment")?;
    assert!(status.renewal_requested);
    status.connected = true;
    status.applied_rev = Revision::new(4);
    let rotate = || NodeUpdate::Rotate {
        current: issued.fingerprint.clone(),
        request: request(NodeRole::Edge, "rotation", &replacement.csr),
    };
    let next = store
        .update_node(&id, rotate())
        .await?
        .ok_or("missing rotation")?;
    assert_eq!(
        second.update_node(&id, rotate()).await?.as_ref(),
        Some(&next)
    );
    assert_eq!(calls.load(Ordering::SeqCst), 3);
    second
        .update_node(&id, auth(NodeRole::Edge, &next.fingerprint, false))
        .await?;
    store
        .update_node(&id, auth(NodeRole::Edge, &issued.fingerprint, true))
        .await?;
    second
        .update_node(&id, auth(NodeRole::Edge, &next.fingerprint, true))
        .await?;
    store.upsert_node_status(status).await?;
    let stored = store.get_node(&id).await?.ok_or("missing updated status")?;
    assert_eq!(
        stored.certificate_fingerprint.as_deref(),
        Some(next.fingerprint.as_str())
    );
    assert_eq!(stored.applied_rev, Revision::new(4));
    assert!(!stored.renewal_requested);
    assert!(
        store
            .update_node(&id, auth(NodeRole::Edge, &issued.fingerprint, true))
            .await
            .is_err()
    );
    assert!(store.update_node(&id, original()).await.is_err());
    assert!(store.update_node(&id, rotate()).await.is_err());
    let peer_identity = nozdormu_node::CredentialKind::MeshPeer.identity(&id, Algorithm::P256)?;
    let peer_csr = SigningRequest::new(&peer_identity)?;
    let mesh = |fp: &str, csr: &str| -> Result<NodeUpdate, zilliax::Error> {
        Ok(NodeUpdate::Mesh {
            current: fp.into(),
            request: NodeRequest::from_csr(
                nozdormu_proto::NodeCsr {
                    node_id: id.clone(),
                    role: NodeRole::Edge,
                    operation: "peer-1".into(),
                    csr_pem: csr.to_owned(),
                },
                issuer.clone(),
                Algorithm::P256,
                3600,
                nozdormu_node::CredentialKind::MeshPeer,
            )?,
        })
    };
    assert!(
        store
            .update_node(&id, mesh(&issued.fingerprint, &peer_csr.csr)?)
            .await
            .is_err()
    );
    let (one, two) = tokio::join!(
        store.update_node(&id, mesh(&next.fingerprint, &peer_csr.csr)?),
        second.update_node(&id, mesh(&next.fingerprint, &peer_csr.csr)?)
    );
    let peer = one?.ok_or("missing mesh certificate")?;
    assert_eq!(Some(&peer), two?.as_ref());
    assert_ne!(peer.fingerprint, next.fingerprint);
    assert!(
        store
            .update_node(&id, mesh(&next.fingerprint, &replacement.csr)?)
            .await
            .is_err()
    );
    assert_eq!(store.get_node(&id).await?.as_ref(), Some(&stored));
    let revoke = |fingerprint: &str| NodeUpdate::Revoke {
        fingerprint: fingerprint.to_owned(),
    };
    assert!(matches!(
        store.update_node(&id, revoke(&issued.fingerprint)).await,
        Err(StoreError::Conflict)
    ));
    let mut changes = second.subscribe_node_changes();
    store.update_node(&id, revoke(&next.fingerprint)).await?;
    assert_eq!(
        tokio::time::timeout(std::time::Duration::from_secs(3), changes.recv()).await??,
        id
    );
    second.update_node(&id, revoke(&next.fingerprint)).await?;
    assert!(
        second
            .update_node(&id, auth(NodeRole::Edge, &next.fingerprint, true))
            .await
            .is_err()
    );
    assert!(
        second
            .update_node(&id, NodeUpdate::RequestRotation)
            .await
            .is_err()
    );
    assert!(store.upsert_node_status(stored).await.is_err());
    assert!(
        store
            .update_node(&id, mesh(&next.fingerprint, &peer_csr.csr)?)
            .await
            .is_err()
    );
    let revoked = second.get_node(&id).await?.ok_or("missing revocation")?;
    assert!(revoked.certificate_revoked && !revoked.connected && !revoked.renewal_requested);
    Ok(())
}

#[tokio::test]
async fn redb_node_identity() -> Result<(), Box<dyn std::error::Error>> {
    let dir = tempfile::tempdir()?;
    let store = RedbCtrlStore::open(dir.path().join("registry.redb")).await?;
    exercise(&store, &store).await
}

#[cfg(feature = "postgres")]
#[tokio::test]
#[allow(clippy::disallowed_methods)]
async fn postgres_node_identity() -> Result<(), Box<dyn std::error::Error>> {
    use nozdormu_ctrl_store::{PgCtrlStore, PgStoreConfig, PgTlsMode};
    let Ok(url) = std::env::var("NOZDORMU_TEST_PG_URL") else {
        return Ok(());
    };
    let first = PgCtrlStore::connect(PgStoreConfig::new(url.clone(), PgTlsMode::Disable)).await?;
    let second = PgCtrlStore::connect(PgStoreConfig::new(url, PgTlsMode::Disable)).await?;
    exercise(&first, &second).await
}
