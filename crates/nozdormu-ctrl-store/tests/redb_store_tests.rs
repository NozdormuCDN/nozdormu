//! Integration tests for `EnvelopeCipher`, `RedbCtrlStore`, and `CtrlLersStore`.

use std::sync::Arc;

use lers::storage::{
    AccountId, AccountStore, CertName, CertStore, CertificateBundle, RenewalFailure, RenewalState,
    RenewalStateStore, StoredAccount,
};
use nozdormu_ctrl_store::{
    ALG_ML_KEM_1024_HKDF_SHA384_AES_256_GCM, ClusterCaState, CreateJoinToken, CtrlLersStore,
    CtrlStore, DeltaResult, DnsDeltaResult, EnvelopeCipher, RedbCtrlStore, SecretAad, StoreError,
    project_upstream, sha256_bytes,
};
use nozdormu_proto::{
    ApiTokenDto, ApiTokenRole, CachePolicyConfig, CertId, CertSource, CertificateBundleDto,
    CompressionConfig, DnsConfigDeltaOp, DnsRecordConfig, DnsRecordData, DnsRecordId,
    DnsZoneConfig, DnsZoneId, DnssecKeyMaterial, EdgeConfigDeltaOp, EncryptedOriginMtls,
    GeoOverrideRule, GslbEndpoint, GslbPoolConfig, GslbPoolId, HealthCheckConfig, IpAclConfig,
    LbPolicy, NodeId, PrefetchRequest, PurgeKind, PurgeMode, PurgeRequest, Revision, SealedBlob,
    SecretText, SiteConfig, SiteId, SiteWafBinding, TenantConfig, TenantId, UpstreamEndpoint,
    UpstreamPoolConfig, UpstreamPoolId, UrlAuthConfig, UrlAuthMode, WafMode, WafProfileConfig,
    WafProfileId,
};
use rcgen::{CertificateParams, KeyPair, PKCS_ECDSA_P256_SHA256};
use secrecy::{ExposeSecret, SecretString};
use tempfile::TempDir;
use time::OffsetDateTime;
use url::Url;

fn test_cipher() -> Result<EnvelopeCipher, StoreError> {
    EnvelopeCipher::new(1, [0x42u8; 32])
}

fn sample_site(
    cipher: &EnvelopeCipher,
    tenant: &str,
    site: &str,
) -> Result<SiteConfig, StoreError> {
    let encrypted_secret = cipher.seal_text(
        SecretAad::site_url_auth(tenant, site),
        &SecretText::new("super-hmac-secret"),
    )?;
    Ok(SiteConfig {
        automatic_https: std::collections::BTreeMap::new(),
        id: SiteId::new(site),
        tenant_id: TenantId::new(tenant),
        hosts: vec![format!("{site}.example.com")],
        upstream_pool: UpstreamPoolId::new("pool-1"),
        origin_shield: None,
        cache_policy: CachePolicyConfig::default(),
        rules: Vec::new(),
        acl: IpAclConfig::default(),
        rate_limit: None,
        url_auth: Some(UrlAuthConfig {
            secret_id: "k1".to_owned(),
            encrypted_secret,
            ttl_secs: 300,
            param_name: "sig".to_owned(),
            sign_mode: UrlAuthMode::HmacSha256Hex,
        }),
        compression: CompressionConfig::default(),
        waf: SiteWafBinding {
            profile_id: Some(WafProfileId::new("crs-base")),
            mode: WafMode::On,
            disabled_rule_ids: vec![920_350],
            disabled_rule_ranges: Vec::new(),
            disabled_tags: Vec::new(),
        },
        h3_alt_svc: true,
    })
}

fn sample_pool(cipher: &EnvelopeCipher) -> Result<UpstreamPoolConfig, StoreError> {
    Ok(UpstreamPoolConfig {
        id: UpstreamPoolId::new("pool-1"),
        tenant_id: TenantId::new("t1"),
        endpoints: vec![UpstreamEndpoint {
            addr: "127.0.0.1:8080".to_owned(),
            weight: 100,
            tls: false,
        }],
        lb_policy: LbPolicy::P2cEwma,
        health_check: HealthCheckConfig::default(),
        origin_sni: Some("origin.internal".to_owned()),
        origin_mtls: Some(EncryptedOriginMtls {
            client_cert_pem: "CERT-PEM".to_owned(),
            encrypted_client_key: cipher.seal_text(
                SecretAad::upstream_origin_mtls("t1", "pool-1"),
                &SecretText::new("ORIGIN-KEY-PEM"),
            )?,
            ca_pem: None,
        }),
        pqc_strict: false,
    })
}

#[test]
fn envelope_cipher_roundtrip_aad_binding_and_rotation() {
    let old_cipher = EnvelopeCipher::new(1, [0x11u8; 32]).unwrap();
    let aad = SecretAad::site_url_auth("tenant-a", "site-1");

    let blob1 = old_cipher
        .seal_text(aad, &SecretText::new("secret-value"))
        .unwrap();
    let blob2 = old_cipher
        .seal_text(aad, &SecretText::new("secret-value"))
        .unwrap();
    assert_ne!(blob1.nonce, blob2.nonce);
    assert_ne!(blob1.ciphertext, blob2.ciphertext);

    let opened = old_cipher.open_text(aad, &blob1).unwrap();
    assert_eq!(opened.expose_secret(), "secret-value");

    // AAD mismatch on tenant_id, entity_kind, or entity_id must fail authentication.
    assert!(matches!(
        old_cipher.open_text(SecretAad::site_url_auth("tenant-b", "site-1"), &blob1),
        Err(StoreError::Crypto(_))
    ));
    assert!(matches!(
        old_cipher.open_text(
            SecretAad::new("tenant-a", "upstream_origin_mtls", "site-1"),
            &blob1
        ),
        Err(StoreError::Crypto(_))
    ));
    assert!(matches!(
        old_cipher.open_text(SecretAad::site_url_auth("tenant-a", "site-2"), &blob1),
        Err(StoreError::Crypto(_))
    ));

    // Cross-field delimiter collision must be rejected because AAD encoding is length-prefixed.
    let ambig_blob = old_cipher
        .seal(SecretAad::new("a/b", "c", "d"), b"payload")
        .unwrap();
    assert!(matches!(
        old_cipher.open(SecretAad::new("a", "b/c", "d"), &ambig_blob),
        Err(StoreError::Crypto(_))
    ));

    // Tampered ciphertext fails.
    let mut tampered = blob1.clone();
    tampered.ciphertext[0] ^= 0xff;
    assert!(matches!(
        old_cipher.open_text(aad, &tampered),
        Err(StoreError::Crypto(_))
    ));

    // KEK rotation: key_id 2 can decrypt key_id 1 blobs when registered via with_previous_key.
    let rotated = EnvelopeCipher::new(2, [0x22u8; 32])
        .unwrap()
        .with_previous_key(1, [0x11u8; 32])
        .unwrap();
    assert_eq!(
        rotated.open_text(aad, &blob1).unwrap().expose_secret(),
        "secret-value"
    );
    let fresh = rotated
        .seal_text(aad, &SecretText::new("new-secret"))
        .unwrap();
    assert_eq!(fresh.key_id, 2);

    // Unknown key_id returns StoreError::UnknownKeyId.
    let without_old = EnvelopeCipher::new(2, [0x22u8; 32]).unwrap();
    assert!(matches!(
        without_old.open_text(aad, &blob1),
        Err(StoreError::UnknownKeyId(1))
    ));
}

#[tokio::test]
async fn redb_tenants_tokens_and_idempotent_bootstrap_admin() {
    let dir = TempDir::new().unwrap();
    let store = RedbCtrlStore::open(dir.path().join("ctrl.redb"))
        .await
        .unwrap();

    // Tenants CRUD
    let t1 = TenantConfig {
        id: TenantId::new("t-alpha"),
        name: "Alpha".to_owned(),
        enabled: true,
        created_at_ms: 1_000,
    };
    store.upsert_tenant(t1.clone()).await.unwrap();
    assert_eq!(
        store.get_tenant(&TenantId::new("t-alpha")).await.unwrap(),
        Some(t1.clone())
    );
    assert_eq!(store.list_tenants().await.unwrap(), vec![t1]);
    assert!(
        store
            .delete_tenant(&TenantId::new("t-alpha"))
            .await
            .unwrap()
    );
    assert!(
        !store
            .delete_tenant(&TenantId::new("t-alpha"))
            .await
            .unwrap()
    );

    assert!(!store.has_any_admin_token(1_000).await.unwrap());

    let admin_dto = ApiTokenDto {
        id: "tok-boot".to_owned(),
        name: "bootstrap".to_owned(),
        role: ApiTokenRole::Admin,
        tenant_id: None,
        created_at_ms: 1_000,
        expires_at_ms: None,
    };
    assert!(
        store
            .ensure_bootstrap_admin_token(
                admin_dto.clone(),
                sha256_bytes(b"raw-boot-secret"),
                1_000,
            )
            .await
            .unwrap()
    );
    assert!(store.has_any_admin_token(1_000).await.unwrap());
    assert!(
        !store
            .ensure_bootstrap_admin_token(
                ApiTokenDto {
                    id: "tok-boot-2".to_owned(),
                    ..admin_dto.clone()
                },
                sha256_bytes(b"raw-boot-secret-2"),
                1_000,
            )
            .await
            .unwrap()
    );
    assert_eq!(
        store.verify_token("raw-boot-secret", 2_000).await.unwrap(),
        Some(admin_dto)
    );
    assert_eq!(store.verify_token("wrong", 2_000).await.unwrap(), None);

    let op_dto = ApiTokenDto {
        id: "tok-op".to_owned(),
        name: "op".to_owned(),
        role: ApiTokenRole::TenantOperator,
        tenant_id: Some(TenantId::new("t-beta")),
        created_at_ms: 1_000,
        expires_at_ms: Some(5_000),
    };
    store
        .create_token(op_dto.clone(), sha256_bytes(b"op-secret"))
        .await
        .unwrap();
    assert_eq!(
        store.verify_token("op-secret", 4_999).await.unwrap(),
        Some(op_dto)
    );
    assert_eq!(store.verify_token("op-secret", 5_000).await.unwrap(), None);
    assert_eq!(
        store
            .list_tokens(Some(&TenantId::new("t-beta")))
            .await
            .unwrap()
            .len(),
        1
    );
    assert!(store.revoke_token("tok-op").await.unwrap());
    assert_eq!(store.verify_token("op-secret", 2_000).await.unwrap(), None);
}

#[tokio::test]
async fn redb_atomic_revisions_and_snapshot_projection() {
    let dir = TempDir::new().unwrap();
    let cipher = test_cipher().unwrap();
    let store = RedbCtrlStore::open(dir.path().join("ctrl.redb"))
        .await
        .unwrap();
    let mut rev_rx = store.subscribe_revisions().unwrap();

    assert_eq!(store.current_revision().await.unwrap(), Revision::ZERO);

    assert_eq!(
        store
            .upsert_upstream_pool(sample_pool(&cipher).unwrap())
            .await
            .unwrap(),
        Revision::new(1)
    );
    assert_eq!(rev_rx.recv().await.unwrap(), Revision::new(1));

    let waf = WafProfileConfig {
        id: WafProfileId::new("crs-base"),
        tenant_id: None,
        content_sha256: [0xaa; 32],
        directives_bundle: vec![("main.conf".to_owned(), b"SecRuleEngine On".to_vec())],
    };
    assert_eq!(
        store.upsert_waf_profile(waf).await.unwrap(),
        Revision::new(2)
    );
    assert_eq!(
        store
            .upsert_site(sample_site(&cipher, "t1", "site-1").unwrap())
            .await
            .unwrap(),
        Revision::new(3)
    );

    let cert = CertificateBundleDto {
        delivery: None,
        id: CertId::new("cert-1"),
        tenant_id: TenantId::new("t1"),
        subjects: vec!["site-1.example.com".to_owned()],
        chain_pem: "CHAIN-PEM".to_owned(),
        encrypted_key: cipher
            .seal_text(
                SecretAad::certificate_key("t1", "cert-1"),
                &SecretText::new("CERT-KEY-PEM"),
            )
            .unwrap(),
        not_after_unix: 2_000_000_000,
        source: CertSource::Custom,
    };
    assert_eq!(
        store.upsert_certificate(cert).await.unwrap(),
        Revision::new(4)
    );

    let purge = PurgeRequest {
        id: 10,
        site_id: SiteId::new("site-1"),
        kind: PurgeKind::Prefix("/assets/".to_owned()),
        mode: PurgeMode::Delete,
        issued_at_ms: 123_456,
    };
    assert_eq!(
        store.record_purge(purge.clone()).await.unwrap(),
        Revision::new(5)
    );

    let prefetch = PrefetchRequest {
        id: 20,
        site_id: SiteId::new("site-1"),
        urls: vec!["https://site-1.example.com/index.html".to_owned()],
    };
    assert_eq!(
        store.record_prefetch(prefetch).await.unwrap(),
        Revision::new(6)
    );

    let snap = store.build_edge_snapshot(&cipher).await.unwrap();
    assert_eq!(snap.revision, Revision::new(6));
    assert_eq!(
        snap.sites[0]
            .url_auth
            .as_ref()
            .unwrap()
            .secret
            .expose_secret(),
        "super-hmac-secret"
    );
    assert_eq!(
        snap.upstreams[0]
            .origin_mtls
            .as_ref()
            .unwrap()
            .client_key_pem
            .expose_secret(),
        "ORIGIN-KEY-PEM"
    );
    assert_eq!(snap.certificates[0].key_pem.expose_secret(), "CERT-KEY-PEM");
    assert_eq!(snap.purge_watermarks, vec![purge]);
}

#[tokio::test]
async fn redb_delta_compaction_and_reopen_persistence() {
    let dir = TempDir::new().unwrap();
    let db_path = dir.path().join("ctrl.redb");
    let cipher = test_cipher().unwrap();
    let store = RedbCtrlStore::open(&db_path).await.unwrap();

    for i in 1..=6u32 {
        store
            .upsert_site(sample_site(&cipher, "t1", &format!("site-{i}")).unwrap())
            .await
            .unwrap();
    }

    let DeltaResult::Deltas(events) = store
        .list_events_since(Revision::new(2), &cipher)
        .await
        .unwrap()
    else {
        panic!("expected deltas");
    };
    assert_eq!(events.len(), 4);
    assert!(matches!(events[0].op, EdgeConfigDeltaOp::UpsertSite(_)));
    assert_eq!(events[3].revision, Revision::new(6));

    assert_eq!(
        store
            .list_events_since(Revision::new(6), &cipher)
            .await
            .unwrap(),
        DeltaResult::Deltas(Vec::new())
    );
    assert_eq!(
        store
            .list_events_since(Revision::new(7), &cipher)
            .await
            .unwrap(),
        DeltaResult::SnapshotRequired
    );

    assert_eq!(
        store
            .compact_changelog_before(Revision::new(4))
            .await
            .unwrap(),
        3
    );
    drop(store);
    let reopened = RedbCtrlStore::open(&db_path).await.unwrap();
    assert_eq!(reopened.current_revision().await.unwrap(), Revision::new(6));
    assert!(matches!(
        reopened
            .list_events_since(Revision::new(3), &cipher)
            .await
            .unwrap(),
        DeltaResult::Deltas(evs) if evs.len() == 3
    ));
    assert_eq!(
        reopened
            .list_events_since(Revision::new(2), &cipher)
            .await
            .unwrap(),
        DeltaResult::SnapshotRequired
    );
    assert_eq!(
        reopened
            .delete_site(&SiteId::new("site-1"))
            .await
            .unwrap()
            .unwrap(),
        Revision::new(7)
    );
}

#[tokio::test]
async fn redb_join_tokens_and_node_enrollment() {
    let dir = TempDir::new().unwrap();
    let store = RedbCtrlStore::open(dir.path().join("ctrl.redb"))
        .await
        .unwrap();

    store
        .create_join_token(CreateJoinToken {
            token_id: "jt-1".to_owned(),
            token_sha256: sha256_bytes(b"join-secret-1"),
            node_id: Some(NodeId::new("edge-1")),
            created_at_ms: 1_000,
            expires_at_ms: 10_000,
        })
        .await
        .unwrap();

    assert!(matches!(
        store
            .consume_join_token_and_enroll("join-secret-1", &NodeId::new("edge-2"), 2_000)
            .await,
        Err(StoreError::JoinTokenNodeMismatch { .. })
    ));

    let consumed = store
        .consume_join_token_and_enroll("join-secret-1", &NodeId::new("edge-1"), 2_000)
        .await
        .unwrap();
    assert!(consumed.consumed);
    assert!(matches!(
        store
            .consume_join_token_and_enroll("join-secret-1", &NodeId::new("edge-1"), 2_500)
            .await,
        Err(StoreError::JoinTokenAlreadyUsed)
    ));

    store
        .create_join_token(CreateJoinToken {
            token_id: "jt-expired".to_owned(),
            token_sha256: sha256_bytes(b"join-expired"),
            node_id: None,
            created_at_ms: 1_000,
            expires_at_ms: 5_000,
        })
        .await
        .unwrap();
    assert!(matches!(
        store
            .consume_join_token_and_enroll("join-expired", &NodeId::new("edge-3"), 5_001)
            .await,
        Err(StoreError::JoinTokenExpired)
    ));

    let mut node = store
        .get_node(&NodeId::new("edge-1"))
        .await
        .unwrap()
        .unwrap();
    node.connected = true;
    node.applied_rev = Revision::new(4);
    store.upsert_node_status(node.clone()).await.unwrap();
    assert_eq!(
        store.get_node(&NodeId::new("edge-1")).await.unwrap(),
        Some(node)
    );
}

#[tokio::test]
async fn redb_cluster_ca_and_leader_leases() {
    let dir = TempDir::new().unwrap();
    let store = RedbCtrlStore::open(dir.path().join("ctrl.redb"))
        .await
        .unwrap();
    let cipher = test_cipher().unwrap();

    let ca1 = ClusterCaState {
        ca_cert_pem: "CA-1".to_owned(),
        encrypted_ca_key: cipher
            .seal_text(SecretAad::cluster_ca(), &SecretText::new("KEY-1"))
            .unwrap(),
        created_at_ms: 1_000,
    };
    let ca2 = ClusterCaState {
        ca_cert_pem: "CA-2".to_owned(),
        encrypted_ca_key: cipher
            .seal_text(SecretAad::cluster_ca(), &SecretText::new("KEY-2"))
            .unwrap(),
        created_at_ms: 2_000,
    };
    assert_eq!(
        store.save_cluster_ca_if_absent(ca1.clone()).await.unwrap(),
        ca1
    );
    assert_eq!(store.save_cluster_ca_if_absent(ca2).await.unwrap(), ca1);

    assert!(
        store
            .try_acquire_named_lease("ctrl-leader", "ctrl-a", 30, 1_000)
            .await
            .unwrap()
    );
    assert!(
        !store
            .try_acquire_named_lease("ctrl-leader", "ctrl-b", 30, 10_000)
            .await
            .unwrap()
    );
    assert!(
        store
            .try_acquire_named_lease("ctrl-leader", "ctrl-a", 30, 10_000)
            .await
            .unwrap()
    );
    assert!(
        !store
            .try_acquire_named_lease("ctrl-leader", "ctrl-b", 30, 39_999)
            .await
            .unwrap()
    );
    assert!(
        store
            .try_acquire_named_lease("ctrl-leader", "ctrl-b", 30, 40_000)
            .await
            .unwrap()
    );
    assert!(!store.release_lease("ctrl-leader", "ctrl-a").await.unwrap());
    assert!(store.release_lease("ctrl-leader", "ctrl-b").await.unwrap());
}

#[tokio::test]
async fn redb_lers_storage_adapter_roundtrip() {
    let dir = TempDir::new().unwrap();
    let store = Arc::new(
        RedbCtrlStore::open(dir.path().join("lers.redb"))
            .await
            .unwrap(),
    );
    let cipher = Arc::new(test_cipher().unwrap());
    let lers = CtrlLersStore::new(store, cipher);

    let acc_id = AccountId::try_new("le-prod").unwrap();
    let account = StoredAccount {
        directory: Url::parse("https://acme.example.com/dir").unwrap(),
        account_url: Url::parse("https://acme.example.com/acct/1").unwrap(),
        contact: vec![Url::parse("mailto:ops@example.com").unwrap()],
        private_key_pem: SecretString::from("ACCT-KEY-PEM".to_owned()),
        pending_private_key_pem: Some(SecretString::from("PENDING-KEY-PEM".to_owned())),
        created_at: OffsetDateTime::UNIX_EPOCH,
    };
    lers.save_account(&acc_id, &account).await.unwrap();
    let loaded_acc = lers.load_account(&acc_id).await.unwrap().unwrap();
    assert_eq!(loaded_acc.account_url, account.account_url);
    assert_eq!(loaded_acc.private_key_pem.expose_secret(), "ACCT-KEY-PEM");
    assert_eq!(
        loaded_acc
            .pending_private_key_pem
            .as_ref()
            .unwrap()
            .expose_secret(),
        "PENDING-KEY-PEM"
    );

    let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
    let cert_params = CertificateParams::new(vec!["cdn.example.com".to_owned()]).unwrap();
    let cert = cert_params.self_signed(&key).unwrap();
    let cert_name = CertName::try_new("cdn-example").unwrap();
    let bundle = CertificateBundle::try_new(
        cert_name.clone(),
        cert.pem(),
        SecretString::from(key.serialize_pem()),
    )
    .unwrap();
    lers.save_certificate(&bundle).await.unwrap();
    assert_eq!(
        lers.list_certificates().await.unwrap(),
        vec![cert_name.clone()]
    );
    let loaded_bundle = lers.load_certificate(&cert_name).await.unwrap().unwrap();
    assert_eq!(loaded_bundle.chain_pem(), cert.pem());
    assert_eq!(
        loaded_bundle.private_key_pem().expose_secret(),
        key.serialize_pem()
    );

    let mut renewal = RenewalState::default();
    renewal.entropy = 999;
    renewal.failures = 2;
    renewal.last_failure = Some(RenewalFailure::new(
        OffsetDateTime::UNIX_EPOCH,
        "transient".to_owned(),
    ));
    lers.save_renewal_state(&cert_name, &renewal).await.unwrap();
    let loaded_renewal = lers.load_renewal_state(&cert_name).await.unwrap().unwrap();
    assert_eq!(loaded_renewal, renewal);
}

#[test]
fn ml_kem_1024_envelope_cipher_roundtrip_aad_tamper_and_rotation() {
    let (cipher1, key1_bytes) = EnvelopeCipher::generate_kem_1024(1).unwrap();
    assert_eq!(cipher1.primary_key_id(), 1);
    assert_eq!(key1_bytes.len(), 4744);
    assert_eq!(&key1_bytes[..8], b"NOZKEMK1");

    let reloaded = EnvelopeCipher::from_kem_1024_bytes(1, &key1_bytes).unwrap();
    assert_eq!(reloaded.primary_key_id(), 1);

    let aad = SecretAad::certificate_key("tenant-pqc", "cert-1");
    let blob1 = cipher1
        .seal_text(aad, &SecretText::new("-----BEGIN ML-DSA KEY-----"))
        .unwrap();
    let blob2 = cipher1
        .seal_text(aad, &SecretText::new("-----BEGIN ML-DSA KEY-----"))
        .unwrap();
    assert_eq!(blob1.key_id, 1);
    assert_eq!(
        blob1.algorithm.as_deref(),
        Some(ALG_ML_KEM_1024_HKDF_SHA384_AES_256_GCM)
    );
    assert_eq!(blob1.kem_ciphertext.as_ref().map(Vec::len), Some(1568));
    assert_eq!(blob1.hkdf_salt.as_ref().map(Vec::len), Some(16));
    assert_ne!(blob1.nonce, blob2.nonce);
    assert_ne!(blob1.kem_ciphertext, blob2.kem_ciphertext);
    assert_ne!(blob1.hkdf_salt, blob2.hkdf_salt);
    assert_ne!(blob1.ciphertext, blob2.ciphertext);

    assert_eq!(
        reloaded.open_text(aad, &blob1).unwrap().expose_secret(),
        "-----BEGIN ML-DSA KEY-----"
    );

    // JSON roundtrip preserves PQC metadata and decrypts cleanly.
    let json = serde_json::to_string(&blob1).unwrap();
    let parsed_blob: SealedBlob = serde_json::from_str(&json).unwrap();
    assert_eq!(
        reloaded
            .open_text(aad, &parsed_blob)
            .unwrap()
            .expose_secret(),
        "-----BEGIN ML-DSA KEY-----"
    );

    // AAD mismatch must fail.
    assert!(matches!(
        reloaded.open_text(SecretAad::certificate_key("tenant-other", "cert-1"), &blob1),
        Err(StoreError::Crypto(_))
    ));
    assert!(matches!(
        reloaded.open_text(SecretAad::site_url_auth("tenant-pqc", "cert-1"), &blob1),
        Err(StoreError::Crypto(_))
    ));
    assert!(matches!(
        reloaded.open_text(SecretAad::certificate_key("tenant-pqc", "cert-2"), &blob1),
        Err(StoreError::Crypto(_))
    ));

    // Tampered ciphertext, nonce, kem_ciphertext, and hkdf_salt must all fail.
    let mut bad_ct = blob1.clone();
    bad_ct.ciphertext[0] ^= 0xff;
    assert!(matches!(
        reloaded.open_text(aad, &bad_ct),
        Err(StoreError::Crypto(_))
    ));

    let mut bad_nonce = blob1.clone();
    bad_nonce.nonce[0] ^= 0x01;
    assert!(matches!(
        reloaded.open_text(aad, &bad_nonce),
        Err(StoreError::Crypto(_))
    ));

    let mut bad_kem_ct = blob1.clone();
    bad_kem_ct.kem_ciphertext.as_mut().unwrap()[42] ^= 0x55;
    assert!(matches!(
        reloaded.open_text(aad, &bad_kem_ct),
        Err(StoreError::Crypto(_))
    ));

    let mut bad_salt = blob1.clone();
    bad_salt.hkdf_salt.as_mut().unwrap()[3] ^= 0xaa;
    assert!(matches!(
        reloaded.open_text(aad, &bad_salt),
        Err(StoreError::Crypto(_))
    ));
}

#[test]
fn ml_kem_1024_envelope_cipher_rejects_malformed_metadata_and_rotates_keys() {
    let (cipher1, key1_bytes) = EnvelopeCipher::generate_kem_1024(1).unwrap();
    let aad = SecretAad::certificate_key("tenant-pqc", "cert-1");
    let blob1 = cipher1
        .seal_text(aad, &SecretText::new("-----BEGIN ML-DSA KEY-----"))
        .unwrap();

    // Malformed KEM metadata and unknown algorithms must fail cleanly.
    let mut missing_kem_ct = blob1.clone();
    missing_kem_ct.kem_ciphertext = None;
    assert!(matches!(
        cipher1.open(aad, &missing_kem_ct),
        Err(StoreError::Crypto(_))
    ));

    let mut bad_kem_len = blob1.clone();
    bad_kem_len.kem_ciphertext.as_mut().unwrap().truncate(128);
    assert!(matches!(
        cipher1.open(aad, &bad_kem_len),
        Err(StoreError::Crypto(_))
    ));

    let mut missing_salt = blob1.clone();
    missing_salt.hkdf_salt = None;
    assert!(matches!(
        cipher1.open(aad, &missing_salt),
        Err(StoreError::Crypto(_))
    ));

    let mut bad_salt_len = blob1.clone();
    bad_salt_len.hkdf_salt.as_mut().unwrap().truncate(8);
    assert!(matches!(
        cipher1.open(aad, &bad_salt_len),
        Err(StoreError::Crypto(_))
    ));

    let mut unknown_alg = blob1.clone();
    unknown_alg.algorithm = Some("rsa-oaep".to_owned());
    assert!(matches!(
        cipher1.open(aad, &unknown_alg),
        Err(StoreError::Crypto(_))
    ));

    let mut downgraded_alg = blob1.clone();
    downgraded_alg.algorithm = Some("aes-256-gcm".to_owned());
    assert!(matches!(
        cipher1.open(aad, &downgraded_alg),
        Err(StoreError::Crypto(_))
    ));

    // KEK rotation with ML-KEM-1024.
    let (cipher2, _key2_bytes) = EnvelopeCipher::generate_kem_1024(2).unwrap();
    assert!(matches!(
        cipher2.open_text(aad, &blob1),
        Err(StoreError::UnknownKeyId(1))
    ));

    let rotated = cipher2.with_previous_kem_1024(1, &key1_bytes).unwrap();
    assert_eq!(
        rotated.open_text(aad, &blob1).unwrap().expose_secret(),
        "-----BEGIN ML-DSA KEY-----"
    );
    let fresh = rotated
        .seal_text(aad, &SecretText::new("rotated-secret"))
        .unwrap();
    assert_eq!(fresh.key_id, 2);
    assert_eq!(
        rotated.open_text(aad, &fresh).unwrap().expose_secret(),
        "rotated-secret"
    );

    // Colliding key_id in KEM namespace is rejected.
    assert!(matches!(
        EnvelopeCipher::generate_kem_1024(2)
            .unwrap()
            .0
            .with_previous_kem_1024(2, &key1_bytes),
        Err(StoreError::InvalidInput(_))
    ));

    // Invalid NOZKEMK1 bytes rejected cleanly.
    assert!(matches!(
        EnvelopeCipher::from_kem_1024_bytes(1, b""),
        Err(StoreError::Crypto(_))
    ));
    assert!(matches!(
        EnvelopeCipher::from_kem_1024_bytes(1, &key1_bytes[..4743]),
        Err(StoreError::Crypto(_))
    ));
    let mut bad_magic = key1_bytes.to_vec();
    bad_magic[7] = b'0';
    assert!(matches!(
        EnvelopeCipher::from_kem_1024_bytes(1, &bad_magic),
        Err(StoreError::Crypto(_))
    ));
}

#[tokio::test]
async fn ml_kem_1024_same_key_id_legacy_compat_and_redb_pqc_projection() {
    let legacy_raw_key = [0x5Au8; 32];
    let legacy_cipher = EnvelopeCipher::new(1, legacy_raw_key).unwrap();
    let aad = SecretAad::site_url_auth("t1", "site-legacy");

    // Symmetric primary still rejects colliding symmetric previous key_id.
    assert!(matches!(
        EnvelopeCipher::new(1, legacy_raw_key)
            .unwrap()
            .with_previous_key(1, [0x11u8; 32]),
        Err(StoreError::InvalidInput(_))
    ));

    let legacy_blob = legacy_cipher
        .seal_text(aad, &SecretText::new("legacy-hmac-secret"))
        .unwrap();
    assert_eq!(legacy_blob.key_id, 1);
    assert_eq!(legacy_blob.algorithm, None);
    assert_eq!(legacy_blob.kem_ciphertext, None);

    // Simulate pre-upgrade persisted JSON (without algorithm/kem_ciphertext/hkdf_salt keys).
    let legacy_json = serde_json::json!({
        "key_id": legacy_blob.key_id,
        "nonce": legacy_blob.nonce,
        "ciphertext": legacy_blob.ciphertext,
    })
    .to_string();
    let deserialized_legacy: SealedBlob = serde_json::from_str(&legacy_json).unwrap();
    let mut explicit_legacy = deserialized_legacy.clone();
    explicit_legacy.algorithm = Some("aes-256-gcm".to_owned());

    // Upgrade to ML-KEM-1024 using the SAME key_id = 1 while retaining legacy symmetric key_id = 1.
    let (upgraded_base, _) = EnvelopeCipher::generate_kem_1024(1).unwrap();
    let upgraded = upgraded_base
        .with_legacy_symmetric_key(1, legacy_raw_key)
        .unwrap();

    assert_eq!(
        upgraded
            .open_text(aad, &deserialized_legacy)
            .unwrap()
            .expose_secret(),
        "legacy-hmac-secret"
    );
    assert_eq!(
        upgraded
            .open_text(aad, &explicit_legacy)
            .unwrap()
            .expose_secret(),
        "legacy-hmac-secret"
    );

    // New writes under upgraded cipher use ML-KEM-1024 with key_id = 1 without collision.
    let new_blob = upgraded
        .seal_text(aad, &SecretText::new("pqc-hmac-secret"))
        .unwrap();
    assert_eq!(new_blob.key_id, 1);
    assert_eq!(
        new_blob.algorithm.as_deref(),
        Some(ALG_ML_KEM_1024_HKDF_SHA384_AES_256_GCM)
    );
    assert_eq!(
        upgraded.open_text(aad, &new_blob).unwrap().expose_secret(),
        "pqc-hmac-secret"
    );
    assert!(matches!(
        legacy_cipher.open_text(aad, &new_blob),
        Err(StoreError::UnknownKeyId(1))
    ));

    // Verify RedbCtrlStore + project_upstream(pqc_strict: true) + snapshot/delta projection with ML-KEM-1024.
    let dir = TempDir::new().unwrap();
    let store = RedbCtrlStore::open(dir.path().join("pqc.redb"))
        .await
        .unwrap();
    let mut strict_pool = sample_pool(&upgraded).unwrap();
    strict_pool.pqc_strict = true;

    let projected = project_upstream(&strict_pool, &upgraded).unwrap();
    assert!(projected.pqc_strict);
    assert_eq!(
        projected
            .origin_mtls
            .as_ref()
            .unwrap()
            .client_key_pem
            .expose_secret(),
        "ORIGIN-KEY-PEM"
    );

    store.upsert_upstream_pool(strict_pool).await.unwrap();
    let snap = store.build_edge_snapshot(&upgraded).await.unwrap();
    assert_eq!(snap.upstreams.len(), 1);
    assert!(snap.upstreams[0].pqc_strict);
    assert_eq!(
        snap.upstreams[0]
            .origin_mtls
            .as_ref()
            .unwrap()
            .client_key_pem
            .expose_secret(),
        "ORIGIN-KEY-PEM"
    );

    let DeltaResult::Deltas(deltas) = store
        .list_events_since(Revision::ZERO, &upgraded)
        .await
        .unwrap()
    else {
        panic!("expected deltas");
    };
    assert_eq!(deltas.len(), 1);
    match &deltas[0].op {
        EdgeConfigDeltaOp::UpsertUpstream(pool) => assert!(pool.pqc_strict),
        other => panic!("unexpected delta op: {other:?}"),
    }
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn redb_dns_crud_cascade_delete_ml_kem_dnssec_and_changelog() {
    let dir = TempDir::new().unwrap();
    let store = RedbCtrlStore::open(dir.path().join("dns.redb"))
        .await
        .unwrap();
    let (cipher, _) = EnvelopeCipher::generate_kem_1024(1).unwrap();
    let mut dns_rx = store.subscribe_dns_revisions().unwrap();

    // Edge revision must remain independent at 0 during DNS mutations.
    assert_eq!(store.current_revision().await.unwrap(), Revision::ZERO);
    assert_eq!(store.current_dns_revision().await.unwrap(), Revision::ZERO);

    let zone = DnsZoneConfig {
        id: DnsZoneId::new("z1"),
        tenant_id: TenantId::new("t1"),
        origin: "example.com".to_owned(),
        primary_ns: "ns1.example.com".to_owned(),
        admin_mbox: "hostmaster.example.com".to_owned(),
        soa_serial: 2_026_121_501,
        refresh_secs: 3600,
        retry_secs: 600,
        expire_secs: 86400,
        minimum_ttl_secs: 60,
        ns_records: vec!["ns1.example.com".to_owned()],
        dnssec_enabled: true,
        enabled: true,
    };
    let r1 = store.upsert_dns_zone(zone.clone()).await.unwrap();
    assert_eq!(r1, Revision::new(1));
    assert_eq!(dns_rx.recv().await.unwrap(), Revision::new(1));
    assert_eq!(store.current_revision().await.unwrap(), Revision::ZERO);

    let rec = DnsRecordConfig {
        id: DnsRecordId::new("r1"),
        zone_id: DnsZoneId::new("z1"),
        tenant_id: TenantId::new("t1"),
        name: "www".to_owned(),
        ttl: 60,
        geo_view: None,
        asn_filter: Vec::new(),
        enabled: true,
        data: DnsRecordData::A(std::net::Ipv4Addr::new(192, 0, 2, 10)),
    };
    let r2 = store.upsert_dns_record(rec.clone()).await.unwrap();
    assert_eq!(r2, Revision::new(2));

    let ksk_id = DnssecKeyMaterial::format_key_id(&zone.id, true, 12345);
    let zsk_id = DnssecKeyMaterial::format_key_id(&zone.id, false, 54321);
    let ksk_secret = vec![0x11u8; 64];
    let zsk_secret = vec![0x22u8; 64];
    let ksk = DnssecKeyMaterial {
        key_id: ksk_id.clone(),
        zone_id: zone.id.clone(),
        tenant_id: zone.tenant_id.clone(),
        key_tag: 12345,
        algorithm: 13,
        is_ksk: true,
        active: true,
        dnskey_rdata: vec![0x01, 0x01, 0x03, 13],
        ds_sha256_digest: [0xAA; 32],
        encrypted_private_key: cipher
            .seal(SecretAad::dnssec_key("t1", &ksk_id), &ksk_secret)
            .unwrap(),
    };
    let zsk = DnssecKeyMaterial {
        key_id: zsk_id.clone(),
        zone_id: zone.id.clone(),
        tenant_id: zone.tenant_id.clone(),
        key_tag: 54321,
        algorithm: 13,
        is_ksk: false,
        active: true,
        dnskey_rdata: vec![0x01, 0x00, 0x03, 13],
        ds_sha256_digest: [0xBB; 32],
        encrypted_private_key: cipher
            .seal(SecretAad::dnssec_key("t1", &zsk_id), &zsk_secret)
            .unwrap(),
    };
    let r3 = store.upsert_dnssec_key(ksk).await.unwrap();
    let r4 = store.upsert_dnssec_key(zsk).await.unwrap();
    assert_eq!(r3, Revision::new(3));
    assert_eq!(r4, Revision::new(4));

    let pool = GslbPoolConfig {
        id: GslbPoolId::new("gslb-1"),
        tenant_id: TenantId::new("t1"),
        endpoints: vec![GslbEndpoint {
            id: "ep1".to_owned(),
            ipv4: Some(std::net::Ipv4Addr::new(198, 51, 100, 1)),
            ipv6: None,
            node_id: Some(NodeId::new("edge-1")),
            country: Some("CN".to_owned()),
            region: Some("BJ".to_owned()),
            lat_e7: 399_042_000,
            lon_e7: 1_164_074_000,
            asns: vec![4134],
            isp_tags: vec!["ct".to_owned()],
            weight: 100,
            max_conns: 1000,
            probe_port: Some(443),
            probe_tls: true,
            enabled: true,
        }],
        backup_pool_id: None,
        max_answers: 2,
        ttl_secs: 30,
        overload_threshold_bps: 9000,
        error_5xx_threshold_bps: 1000,
        health_check: HealthCheckConfig::default(),
        fail_open: true,
    };
    let r5 = store.upsert_gslb_pool(pool).await.unwrap();
    assert_eq!(r5, Revision::new(5));

    let geo = GeoOverrideRule {
        id: "ov-1".to_owned(),
        cidr: "203.0.113.0/24".to_owned(),
        country: Some("CN".to_owned()),
        region: Some("SH".to_owned()),
        asn: Some(4837),
        isp_tag: Some("cu".to_owned()),
        lat_e7: None,
        lon_e7: None,
    };
    let r6 = store.upsert_geo_override(geo).await.unwrap();
    assert_eq!(r6, Revision::new(6));

    // Verify snapshot unseals ML-KEM-1024 DNSSEC keys into SecretBytes.
    let snap = store.build_dns_snapshot(&cipher).await.unwrap();
    assert_eq!(snap.revision, Revision::new(6));
    assert_eq!(snap.zones.len(), 1);
    assert_eq!(snap.records.len(), 1);
    assert_eq!(snap.gslb_pools.len(), 1);
    assert_eq!(snap.geo_overrides.len(), 1);
    assert_eq!(snap.dnssec_keys.len(), 2);
    assert!(
        snap.dnssec_keys
            .iter()
            .any(|k| k.key_id == ksk_id && k.private_key_pkcs8_der.as_slice() == ksk_secret)
    );
    assert!(
        snap.dnssec_keys
            .iter()
            .any(|k| k.key_id == zsk_id && k.private_key_pkcs8_der.as_slice() == zsk_secret)
    );

    // Verify incremental delta batching and compaction.
    let DnsDeltaResult::Deltas(deltas) = store
        .list_dns_events_since(Revision::new(2), &cipher)
        .await
        .unwrap()
    else {
        panic!("expected DNS deltas");
    };
    assert_eq!(deltas.len(), 4);
    assert!(matches!(deltas[0].op, DnsConfigDeltaOp::UpsertDnssecKey(_)));

    // Atomic cascade delete of zone must delete its records and dnssec_keys.
    let r7 = store
        .delete_dns_zone(&DnsZoneId::new("z1"))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(r7, Revision::new(7));
    assert_eq!(store.list_dns_zones(None).await.unwrap(), Vec::new());
    assert_eq!(
        store.list_dns_records(None, None).await.unwrap(),
        Vec::new()
    );
    assert_eq!(store.list_dnssec_keys(None).await.unwrap(), Vec::new());
    assert_eq!(store.list_gslb_pools(None).await.unwrap().len(), 1);

    assert_eq!(
        store
            .compact_dns_changelog_before(Revision::new(5))
            .await
            .unwrap(),
        4
    );
    assert_eq!(
        store
            .list_dns_events_since(Revision::new(3), &cipher)
            .await
            .unwrap(),
        DnsDeltaResult::SnapshotRequired
    );
}
