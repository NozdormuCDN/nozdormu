#![doc = "Lifecycle and projection contracts for both control stores."]
use nozdormu_ctrl_store::{
    CtrlStore, DeltaResult, EncryptedOriginMtls, EnvelopeCipher, RedbCtrlStore, SecretAad,
    StoreError,
};
use nozdormu_proto::{CertId, EdgeConfigDeltaOp, EdgeOriginMtls, Revision, SiteConfig};
use time::OffsetDateTime;
use zilliax::{
    Algorithm, Authority, Challenge, Identity, Plan, Slot, Source, Trust,
    hosted::{Intent, Observation},
};

fn site(id: &str) -> SiteConfig {
    SiteConfig {
        id: id.into(),
        tenant_id: "tenant".into(),
        hosts: vec!["app.example.com".into()],
        automatic_https: std::collections::BTreeMap::new(),
        upstream_pool: "pool".into(),
        origin_shield: None,
        cache_policy: nozdormu_proto::CachePolicyConfig::default(),
        rules: vec![],
        acl: nozdormu_proto::IpAclConfig::default(),
        rate_limit: None,
        url_auth: None,
        compression: nozdormu_proto::CompressionConfig::default(),
        waf: nozdormu_proto::SiteWafBinding::default(),
        h3_alt_svc: false,
    }
}

#[allow(clippy::too_many_lines)]
async fn exercise(
    store: &dyn CtrlStore,
    second: &dyn CtrlStore,
) -> Result<(), Box<dyn std::error::Error>> {
    let cipher = EnvelopeCipher::generate_random(1)?;
    let mut account = nozdormu_ctrl_store::StoredAcmeAccountRecord {
        account_id: "account".into(),
        directory_url: "https://ca.example.org/dir".into(),
        account_url: None,
        contact_urls: vec![],
        encrypted_private_key: cipher.seal(SecretAad::acme_account("account"), b"first")?,
        encrypted_pending_private_key: None,
        created_at_rfc3339: "2026-12-28T00:00:00Z".into(),
    };
    store.save_acme_account(account.clone()).await?;
    let mut rival = account.clone();
    rival.encrypted_private_key = cipher.seal(SecretAad::acme_account("account"), b"other")?;
    assert!(matches!(
        second.save_acme_account(rival).await,
        Err(StoreError::Conflict)
    ));
    account.account_url = Some("https://ca.example.org/acct/1".into());
    second.save_acme_account(account.clone()).await?;
    assert_eq!(store.load_acme_account("account").await?, Some(account));
    let clock = OffsetDateTime::now_utc();
    let now = clock.unix_timestamp();
    let id = CertId::new("app");
    let intent = Intent::new(
        Plan::new(
            Slot::new("tenant", "public", "app")?,
            Identity::server(["app.example.com"])?,
            Source::Acme {
                directory: "https://ca.example.org/dir".into(),
            },
            ["pop-a", "pop-b"],
        )?,
        Challenge::Http01,
        Algorithm::P256,
    )?;
    let mut tenant = nozdormu_proto::TenantConfig {
        id: "tenant".into(),
        name: "Tenant".into(),
        enabled: true,
        created_at_ms: 0,
        certificates: Some(nozdormu_proto::CertificatePolicy {
            domains: ["example.com".to_owned()].into(),
            targets: None,
        }),
    };
    store.upsert_tenant(tenant.clone()).await?;
    let (first, other) = tokio::join!(
        store.upsert_site_with_intents(site("a"), vec![intent.clone()]),
        second.upsert_site_with_intents(site("b"), vec![intent.clone()])
    );
    let site_rev = first?.max(other?);
    let mut record = store
        .get_certificate_lifecycle(&id)
        .await?
        .ok_or("missing intent")?;
    assert_eq!(record.owners.len(), 2);
    assert_eq!(
        store
            .get_site(&"a".into())
            .await?
            .ok_or("missing site")?
            .automatic_https["app.example.com"],
        id
    );
    let mut other = intent.clone();
    other.plan.slot.name = "second".into();
    assert!(matches!(
        second
            .upsert_site_with_intents(site("duplicate"), vec![other])
            .await,
        Err(StoreError::Conflict)
    ));
    assert!(store.get_site(&"duplicate".into()).await?.is_none());
    let mut bad_site = site("c");
    bad_site.tenant_id = "attacker".into();
    assert!(
        store
            .upsert_site_with_intents(bad_site, vec![intent.clone()])
            .await
            .is_err()
    );
    assert!(store.get_site(&"c".into()).await?.is_none());
    let authority = Authority::generate("ctrl-test", Algorithm::P256, clock)?;
    let bundle = authority.issuer.issue(&intent.plan.identity, clock)?;
    let key = cipher.seal(
        SecretAad::certificate_key("tenant", "app"),
        bundle.key_pem().as_bytes(),
    )?;
    let mut local = intent.clone();
    local.challenge = Challenge::Dns01;
    local.plan.slot = Slot::new("tenant", "embedded-dns", "dns-local")?;
    local.plan.targets = ["embedded-dns".to_owned()].into();
    assert!(
        store
            .upsert_site_with_intents(site("resolver"), vec![local.clone()])
            .await
            .is_err()
    );
    let mut resolver = nozdormu_ctrl_store::CertificateLifecycle::new(local);
    let resolver_bundle = authority.issuer.issue(&intent.plan.identity, clock)?;
    let epoch = resolver.state.claim("resolver", now, 30)?;
    resolver.state.prepare(
        epoch,
        cipher.seal(
            SecretAad::certificate_key("tenant", "dns-local"),
            resolver_bundle.key_pem().as_bytes(),
        )?,
        now,
    )?;
    resolver.state.stage(
        epoch,
        &resolver_bundle,
        &Trust::from_pem(authority.root_pem())?,
        now + 300,
        None,
        now,
    )?;
    let resolver = second.commit_certificate_lifecycle(resolver).await?;
    assert!(resolver.projection().is_none());
    assert!(store.get_certificate(&resolver.id()).await?.is_none());
    assert_eq!(store.current_revision().await?, site_rev);
    let mut escaped = resolver.clone();
    escaped.state.intent.plan.targets.insert("pop-a".into());
    assert!(store.commit_certificate_lifecycle(escaped).await.is_err());
    let mut competing = record.clone();
    let epoch = record.state.claim("first", now - 10, 5)?;
    record.state.prepare(epoch, key, now - 10)?;
    let mut acquired = store.commit_certificate_lifecycle(record).await?;
    competing.state.claim("second", now, 20)?;
    assert!(matches!(
        second.commit_certificate_lifecycle(competing).await,
        Err(StoreError::Conflict)
    ));
    assert_eq!(acquired.activity.claims, 1);
    assert!(acquired.activity.queue_delay_ms < 60_000);
    assert_eq!(acquired.activity.retries, 0);
    let stale = acquired.clone();
    let current = acquired.state.claim("second", now, 30)?;
    let mut record = second.commit_certificate_lifecycle(acquired).await?;
    assert_eq!(record.activity.claims, 2);
    assert_eq!(record.activity.retries, 1);
    assert_eq!(record.activity.orders, 0);
    record.state.sending(current, now)?;
    let mut record = second.commit_certificate_lifecycle(record).await?;
    record
        .state
        .receipt(current, "https://ca.example.org/order/1", now)?;
    let record = second.commit_certificate_lifecycle(record).await?;
    let mut record = second.commit_certificate_lifecycle(record).await?;
    assert_eq!(record.activity.orders, 1);
    assert_eq!(store.current_revision().await?, site_rev);
    assert!(store.get_certificate(&id).await?.is_none());
    record.state.stage(
        current,
        &bundle,
        &Trust::from_pem(authority.root_pem())?,
        now + 300,
        None,
        now,
    )?;
    tenant.enabled = false;
    second.upsert_tenant(tenant.clone()).await?;
    assert!(matches!(
        store.commit_certificate_lifecycle(record.clone()).await,
        Err(StoreError::Conflict)
    ));
    assert!(second.get_certificate(&id).await?.is_none());
    tenant.enabled = true;
    second.upsert_tenant(tenant).await?;
    let mut record = store.commit_certificate_lifecycle(record).await?;
    assert!(matches!(
        second.commit_certificate_lifecycle(stale).await,
        Err(StoreError::Conflict)
    ));
    let metrics = std::collections::BTreeMap::from(second.certificate_metrics());
    assert_eq!(metrics["certificate_orders_total"], 1);
    assert_eq!(metrics["certificate_retries_total"], 1);
    assert_eq!(metrics["certificate_stale_writes_total"], 2);
    let published = site_rev.next();
    assert_eq!(record.revision, published);
    let snap = second.build_edge_snapshot(&cipher).await?;
    assert_eq!(snap.revision, published);
    assert_eq!(snap.certificates.len(), 1);
    assert_eq!(
        snap.certificates[0].key_pem.expose_secret(),
        bundle.key_pem()
    );
    let delivery = snap.certificates[0]
        .delivery
        .as_ref()
        .ok_or("missing receipt request")?;
    assert_eq!(delivery.targets.len(), 2);
    let DeltaResult::Deltas(events) = second.list_events_since(site_rev, &cipher).await? else {
        return Err("expected delta".into());
    };
    assert_eq!(events.len(), 1);
    assert_eq!(
        events[0].op,
        EdgeConfigDeltaOp::UpsertCert(Box::new(snap.certificates[0].clone()))
    );
    let mut ack = Observation {
        target: "pop-a".into(),
        operation: delivery.operation.clone(),
        deployment: delivery.deployment,
        fingerprint: bundle.chain.info()?.fingerprint,
        protocol: "h2".into(),
        listener: "127.0.0.1:443".into(),
    };
    record.state.observe(ack.clone(), now)?;
    let mut record = store.commit_certificate_lifecycle(record).await?;
    assert_eq!(store.current_revision().await?, published);
    assert_eq!(record.activity.deliveries, 0);
    let mut reduced = record.clone();
    let mut scope = intent.clone();
    scope.plan.targets.remove("pop-b");
    reduced.state.reconcile(scope)?;
    assert!(reduced.state.active.is_some());
    let mut final_ack = ack.clone();
    final_ack.target = "pop-b".into();
    record.state.observe(final_ack.clone(), now)?;
    let mut record = second.commit_certificate_lifecycle(record).await?;
    assert_eq!(record.activity.deliveries, 1);
    record.state.observe(final_ack, now)?;
    let mut record = store.commit_certificate_lifecycle(record).await?;
    assert_eq!(record.activity.deliveries, 1);
    assert_eq!(record.activity.orders, 1);
    let mut changed = intent;
    changed.plan.targets.remove("pop-b");
    record.state.reconcile(changed)?;
    let mut record = store.commit_certificate_lifecycle(record).await?;
    assert_eq!(record.revision, published.next());
    assert_eq!(record.state.generation, 1);
    ack.target = "pop-b".into();
    assert!(record.state.observe(ack, now).is_err());
    assert!(record.state.active.is_some());
    let mut custom = store
        .get_certificate(&id)
        .await?
        .ok_or("missing published certificate")?;
    custom.delivery = None;
    assert!(store.upsert_certificate(custom).await.is_err());
    assert!(store.delete_certificate(&id).await.is_err());
    store.delete_site(&"a".into()).await?;
    assert!(store.get_certificate(&id).await?.is_some());
    store.delete_site(&"b".into()).await?;
    assert!(store.get_certificate(&id).await?.is_none());
    assert!(
        store
            .get_certificate_lifecycle(&id)
            .await?
            .ok_or("missing tombstone")?
            .state
            .withdrawn
    );
    assert!(store.commit_certificate_lifecycle(record).await.is_err());
    assert!(store.current_revision().await? > Revision::ZERO);
    let mut adopted = store
        .get_certificate_lifecycle(&id)
        .await?
        .ok_or("missing previous record")?
        .state
        .intent;
    adopted.plan.slot.name = "legacy".into();
    let mut adopted = nozdormu_ctrl_store::CertificateLifecycle::new(adopted);
    let epoch = adopted.state.claim("adoption", now, 90)?;
    adopted.state.prepare(
        epoch,
        cipher.seal(
            SecretAad::certificate_key("tenant", "legacy"),
            bundle.key_pem().as_bytes(),
        )?,
        now,
    )?;
    adopted.state.stage(
        epoch,
        &bundle,
        &Trust::from_pem(authority.root_pem())?,
        now + 300,
        None,
        now,
    )?;
    let mut legacy = adopted.projection().ok_or("missing adopted material")?;
    legacy.delivery = None;
    let before = store.upsert_certificate(legacy.clone()).await?;
    let mut wrong = legacy.clone();
    wrong.not_after_unix += 1;
    assert!(matches!(
        second.adopt_certificate(adopted.clone(), wrong).await,
        Err(StoreError::Conflict)
    ));
    assert_eq!(store.current_revision().await?, before);
    let committed = store.adopt_certificate(adopted, legacy.clone()).await?;
    assert_eq!(committed.revision, before.next());
    assert_eq!(
        committed
            .projection()
            .ok_or("missing projection")?
            .chain_pem,
        legacy.chain_pem
    );
    Box::pin(managed_origin(store, second, &cipher)).await?;
    origin_scope(store, second).await
}

fn origin_pool(name: &str) -> nozdormu_ctrl_store::UpstreamPoolConfig {
    use nozdormu_proto::{HealthCheckConfig, LbPolicy, UpstreamEndpoint};
    nozdormu_ctrl_store::UpstreamPoolConfig {
        id: name.into(),
        tenant_id: "tenant".into(),
        endpoints: vec![UpstreamEndpoint {
            addr: "origin.internal:443".into(),
            weight: 1,
            tls: true,
        }],
        lb_policy: LbPolicy::P2cEwma,
        health_check: HealthCheckConfig::default(),
        origin_sni: None,
        origin_mtls: None,
        pqc_strict: false,
    }
}

async fn binding(
    store: &dyn CtrlStore,
    id: &CertId,
) -> Result<nozdormu_ctrl_store::CertificateLifecycle, StoreError> {
    store
        .get_certificate_lifecycle(id)
        .await?
        .ok_or(StoreError::Conflict)
}

async fn managed_origin(
    store: &dyn CtrlStore,
    second: &dyn CtrlStore,
    cipher: &EnvelopeCipher,
) -> Result<(), Box<dyn std::error::Error>> {
    let id = CertId::new("origin:tenant:secure");
    let mut pool = origin_pool("secure");
    pool.origin_mtls = Some(EncryptedOriginMtls::Managed {
        managed: id.clone(),
        ca_pem: None,
        client: None,
    });
    let mut invalid = pool.clone();
    invalid.tenant_id = "foreign".into();
    assert!(second.upsert_upstream_pool(invalid).await.is_err());
    let mut plain = pool.clone();
    plain.endpoints[0].tls = false;
    assert!(second.upsert_upstream_pool(plain).await.is_err());
    let ready = store.upsert_upstream_pool(pool.clone()).await?;
    let pending = second.build_edge_snapshot(cipher).await?;
    assert!(!pending.upstreams.iter().any(|entry| entry.id == pool.id));
    let mut record = binding(second, &id).await?;
    assert_eq!(
        record.state.intent.plan.identity.uri.as_deref(),
        Some("urn:nozdormu:origin:tenant:secure")
    );
    let mut wrong = record.clone();
    wrong.state.intent.plan.identity.uri = Some("urn:nozdormu:origin:tenant:other".into());
    assert!(store.commit_certificate_lifecycle(wrong).await.is_err());
    let now = OffsetDateTime::now_utc();
    let clock = now.unix_timestamp();
    let ca = Authority::generate("origin clients", Algorithm::P256, now)?;
    let epoch = record.state.claim("origin", clock, 60)?;
    let key = Algorithm::P256.private_key_pem()?;
    let sealed = cipher.seal(
        SecretAad::upstream_origin_mtls("tenant", "secure"),
        key.as_bytes(),
    )?;
    record.state.prepare(epoch, sealed, clock)?;
    let mut intent = record.state.intent.clone();
    intent.plan.targets.insert("pop-a".to_owned());
    record.state.reconcile(intent)?;
    record
        .state
        .issue_private(epoch, &ca.issuer, key.clone(), now)?;
    let mut record = store.commit_certificate_lifecycle(record).await?;
    assert_eq!(record.revision, ready.next());
    assert!(record.projection().is_none());
    assert!(second.get_certificate(&id).await?.is_none());
    let snap = second.build_edge_snapshot(cipher).await?;
    let edge = snap
        .upstreams
        .iter()
        .find(|p| p.id == pool.id)
        .ok_or("missing pool")?;
    let Some(EdgeOriginMtls::Managed { certificate, .. }) = &edge.origin_mtls else {
        return Err("missing client".into());
    };
    assert_eq!(certificate.key_pem.expose_secret(), key.as_str());
    let version = &record.state.serving().ok_or("missing material")?.version;
    let ack = Observation {
        operation: version.operation.clone(),
        deployment: record.state.deployment,
        target: "pop-a".into(),
        fingerprint: version.info.fingerprint.clone(),
        protocol: "h2".into(),
        listener: "127.0.0.1:443".into(),
    };
    let mut invalid = record.clone();
    invalid.state.observe(
        Observation {
            listener: "127.0.0.1:8443".into(),
            ..ack.clone()
        },
        clock,
    )?;
    assert!(store.commit_certificate_lifecycle(invalid).await.is_err());
    record.state.observe(ack.clone(), clock)?;
    let stale = store.commit_certificate_lifecycle(record).await?;
    assert_eq!(second.current_revision().await?, snap.revision);
    let mut changed = pool.clone();
    changed.origin_sni = Some("new.example.org".into());
    let edited = second.upsert_upstream_pool(changed).await?;
    let mut current = binding(store, &id).await?;
    assert_eq!(current.state.generation, 1);
    assert!(current.state.observe(ack, clock).is_err());
    assert_eq!(current.revision, edited);
    let loaded = store
        .get_upstream_pool(&pool.id)
        .await?
        .ok_or("lost origin")?;
    let client = loaded
        .origin_mtls
        .as_ref()
        .and_then(EncryptedOriginMtls::client);
    assert!(client.is_some());
    second.exchange_upstream_pool(Some(loaded), None).await?;
    assert!(store.commit_certificate_lifecycle(stale).await.is_err());
    assert!(store.commit_certificate_lifecycle(current).await.is_err());
    let removed = binding(store, &id).await?;
    assert!(removed.state.withdrawn && removed.state.serving().is_none());
    Ok(())
}

async fn origin_scope(
    store: &dyn CtrlStore,
    second: &dyn CtrlStore,
) -> Result<(), Box<dyn std::error::Error>> {
    let pool = origin_pool("pool");
    let mut other = pool.clone();
    other.tenant_id = "foreign".into();
    store.upsert_upstream_pool(pool.clone()).await?;
    let initial = store.current_revision().await?;
    assert!(matches!(
        second.upsert_upstream_pool(other.clone()).await,
        Err(StoreError::Conflict)
    ));
    let mut foreign = site("foreign");
    foreign.tenant_id = other.tenant_id.clone();
    assert!(second.upsert_site(foreign.clone()).await.is_err());
    foreign.upstream_pool = "unassigned".into();
    foreign.origin_shield = Some(pool.id.clone());
    assert!(second.upsert_site(foreign.clone()).await.is_err());
    assert_eq!(store.current_revision().await?, initial);
    let mut edited = pool.clone();
    edited.endpoints[0].weight = 3;
    second
        .exchange_upstream_pool(Some(pool.clone()), Some(edited.clone()))
        .await?;
    assert!(matches!(
        store.exchange_upstream_pool(Some(pool.clone()), None).await,
        Err(StoreError::Conflict)
    ));
    assert!(matches!(
        store
            .exchange_upstream_pool(Some(pool.clone()), Some(pool.clone()))
            .await,
        Err(StoreError::Conflict)
    ));
    assert_eq!(
        store.get_upstream_pool(&pool.id).await?,
        Some(edited.clone())
    );
    store.upsert_site(site("bound")).await?;
    store.exchange_upstream_pool(Some(edited), None).await?;
    assert!(matches!(
        second.upsert_upstream_pool(other).await,
        Err(StoreError::Conflict)
    ));
    assert!(store.get_upstream_pool(&pool.id).await?.is_none());
    let (site_result, pool_result) = tokio::join!(
        store.upsert_site(foreign),
        second.upsert_upstream_pool(pool)
    );
    assert_ne!(site_result.is_ok(), pool_result.is_ok());
    Ok(())
}

#[tokio::test]
async fn redb_site_ownership_and_atomic_publication() -> Result<(), Box<dyn std::error::Error>> {
    let dir = tempfile::tempdir()?;
    let store = RedbCtrlStore::open(dir.path().join("state.redb")).await?;
    Box::pin(exercise(&store, &store)).await
}

#[cfg(feature = "postgres")]
#[tokio::test]
#[allow(clippy::disallowed_methods)]
async fn pg_site_ownership_and_atomic_publication() -> Result<(), Box<dyn std::error::Error>> {
    use nozdormu_ctrl_store::{PgCtrlStore, PgStoreConfig, PgTlsMode};
    let Ok(url) = std::env::var("NOZDORMU_TEST_PG_URL") else {
        return Ok(());
    };
    let first = PgCtrlStore::connect(PgStoreConfig::new(url.clone(), PgTlsMode::Disable)).await?;
    let second = PgCtrlStore::connect(PgStoreConfig::new(url, PgTlsMode::Disable)).await?;
    Box::pin(exercise(&first, &second)).await
}

#[test]
fn stored_pool_tls_policy_and_legacy_client_key_roundtrip() -> Result<(), Box<dyn std::error::Error>>
{
    use nozdormu_ctrl_store::{EncryptedOriginMtls, UpstreamPoolConfig};
    use nozdormu_proto::{
        HealthCheckConfig, LbPolicy, SealedBlob, TenantId, UpstreamEndpoint, UpstreamPoolId,
    };
    let pool = UpstreamPoolConfig {
        id: UpstreamPoolId::new("pool-1"),
        tenant_id: TenantId::new("tenant-a"),
        endpoints: vec![UpstreamEndpoint {
            addr: "203.0.113.5:443".to_owned(),
            weight: 1,
            tls: true,
        }],
        lb_policy: LbPolicy::KetamaHash,
        health_check: HealthCheckConfig::default(),
        origin_sni: None,
        origin_mtls: Some(EncryptedOriginMtls::External {
            client_cert_pem: "CERT".to_owned(),
            encrypted_client_key: SealedBlob {
                key_id: 1,
                nonce: [2; 12],
                ciphertext: vec![5, 6, 7],
                algorithm: None,
                kem_ciphertext: None,
                hkdf_salt: None,
            },
            ca_pem: None,
        }),
        pqc_strict: false,
    };

    let mut json = serde_json::to_value(&pool)?;
    json.as_object_mut()
        .ok_or("expected pool")?
        .remove("pqc_strict");
    assert_eq!(
        serde_json::from_value::<UpstreamPoolConfig>(json.clone())?,
        pool
    );
    json["origin_mtls"]["ca_pem"] = serde_json::json!("ca");
    json["origin_mtls"]
        .as_object_mut()
        .ok_or("expected identity")?
        .remove("encrypted_client_key");
    assert!(serde_json::from_value::<UpstreamPoolConfig>(json).is_err());
    let mut server_auth = pool;
    server_auth.origin_mtls = Some(EncryptedOriginMtls::ServerAuth {
        ca_pem: "roots".into(),
    });
    let cipher = EnvelopeCipher::generate_random(1)?;
    let edge =
        nozdormu_ctrl_store::project_upstream(&server_auth, &cipher)?.ok_or("missing pool")?;
    assert_eq!(
        edge.origin_mtls,
        Some(nozdormu_proto::EdgeOriginMtls::ServerAuth("roots".into()))
    );
    Ok(())
}
