//! Unit/DDL and live PostgreSQL integration tests for `PgCtrlStore`.

#![cfg(feature = "postgres")]

use std::io;
use std::sync::Arc;
use std::time::Duration;

use nozdormu_ctrl_store::{
    ALG_ML_KEM_1024_HKDF_SHA384_AES_256_GCM, CreateJoinToken, CtrlStore, DeltaResult,
    DnsDeltaResult, EnvelopeCipher, MIGRATION_STATEMENTS, PgCtrlStore, PgStoreConfig, PgTlsMode,
    SecretAad, StoreError, build_rustls_client_config, build_rustls_client_config_with_pqc,
    migration_sql, sha256_bytes,
};
use nozdormu_ctrl_store::{EncryptedOriginMtls, UpstreamPoolConfig};
use nozdormu_proto::{
    ApiTokenDto, ApiTokenRole, CachePolicyConfig, CompressionConfig, DnsConfigDeltaOp,
    DnsRecordConfig, DnsRecordData, DnsRecordId, DnsZoneConfig, DnsZoneId, DnssecKeyMaterial,
    GeoOverrideRule, GslbEndpoint, GslbPoolConfig, GslbPoolId, HealthCheckConfig, IpAclConfig,
    LbPolicy, NodeId, Revision, SecretText, SiteConfig, SiteId, SiteWafBinding, TenantConfig,
    TenantId, UpstreamEndpoint, UpstreamPoolId, UrlAuthConfig, UrlAuthMode,
};
use rcgen::{CertificateParams, KeyPair, PKCS_ECDSA_P256_SHA256};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, pem::PemObject as _};
use rustls::{ClientConfig, ClientConnection, NamedGroup, ServerConfig, ServerConnection};
use tokio::sync::broadcast;

#[test]
fn pg_ddl_migrations_are_idempotent_and_complete() {
    let sql = migration_sql();
    assert_eq!(MIGRATION_STATEMENTS.len(), 42);
    for required_table in [
        "ctrl_cluster_meta",
        "ctrl_tenants",
        "ctrl_api_tokens",
        "ctrl_sites",
        "ctrl_upstreams",
        "ctrl_waf_profiles",
        "ctrl_certs",
        "ctrl_certificate_lifecycles",
        "ctrl_authorities",
        "ctrl_purges",
        "ctrl_prefetches",
        "ctrl_join_tokens",
        "ctrl_nodes",
        "ctrl_acme_accounts",
        "ctrl_acme_certs",
        "ctrl_acme_renewal_state",
        "ctrl_changelog",
        "ctrl_leases",
        "ctrl_dns_zones",
        "ctrl_dns_records",
        "ctrl_gslb_pools",
        "ctrl_dnssec_keys",
        "ctrl_geo_overrides",
        "ctrl_dns_changelog",
    ] {
        assert!(
            sql.contains(required_table),
            "missing table `{required_table}` in migration SQL"
        );
    }
    for stmt in MIGRATION_STATEMENTS {
        assert!(
            stmt.contains("IF NOT EXISTS") || stmt.contains("ON CONFLICT"),
            "migration statement must be idempotent: {stmt}"
        );
    }
}

fn drive_in_memory_handshake(
    client_cfg: Arc<ClientConfig>,
    server_cfg: Arc<ServerConfig>,
    server_name: &str,
) -> Result<Option<NamedGroup>, rustls::Error> {
    let sni = ServerName::try_from(server_name.to_owned())
        .map_err(|_| rustls::Error::General("invalid server name".to_owned()))?;
    let mut client = ClientConnection::new(client_cfg, sni)?;
    let mut server = ServerConnection::new(server_cfg)?;

    let mut client_to_server = Vec::new();
    let mut server_to_client = Vec::new();

    for _ in 0..32 {
        client_to_server.clear();
        client
            .write_tls(&mut client_to_server)
            .map_err(|e| rustls::Error::General(e.to_string()))?;
        if !client_to_server.is_empty() {
            let mut cursor = io::Cursor::new(&client_to_server);
            server
                .read_tls(&mut cursor)
                .map_err(|e| rustls::Error::General(e.to_string()))?;
            server.process_new_packets()?;
        }

        server_to_client.clear();
        server
            .write_tls(&mut server_to_client)
            .map_err(|e| rustls::Error::General(e.to_string()))?;
        if !server_to_client.is_empty() {
            let mut cursor = io::Cursor::new(&server_to_client);
            client
                .read_tls(&mut cursor)
                .map_err(|e| rustls::Error::General(e.to_string()))?;
            client.process_new_packets()?;
        }

        if !client.is_handshaking() && !server.is_handshaking() {
            return Ok(client
                .negotiated_key_exchange_group()
                .map(rustls::crypto::SupportedKxGroup::name));
        }
    }

    Err(rustls::Error::General(
        "TLS handshake did not complete within iteration limit".to_owned(),
    ))
}

#[test]
fn pg_rustls_client_config_validates_pem_and_uses_aws_lc_rs() {
    assert!(build_rustls_client_config("").is_err());
    assert!(build_rustls_client_config("not-a-pem").is_err());
    assert!(build_rustls_client_config_with_pqc("", true).is_err());

    let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
    let params = CertificateParams::new(vec!["postgres.internal".to_owned()]).unwrap();
    let cert = params.self_signed(&key).unwrap();

    let cfg_default = build_rustls_client_config(&cert.pem()).unwrap();
    assert!(!cfg_default.alpn_protocols.contains(&b"invalid".to_vec()));
    let default_kx: Vec<_> = cfg_default
        .crypto_provider()
        .kx_groups
        .iter()
        .map(|g| g.name())
        .collect();
    assert_eq!(
        default_kx,
        vec![
            NamedGroup::X25519MLKEM768,
            NamedGroup::secp256r1MLKEM768,
            NamedGroup::MLKEM1024,
            NamedGroup::MLKEM768,
            NamedGroup::X25519,
            NamedGroup::secp384r1,
            NamedGroup::secp256r1,
        ]
    );

    let cfg_priority = build_rustls_client_config_with_pqc(&cert.pem(), false).unwrap();
    let priority_kx: Vec<_> = cfg_priority
        .crypto_provider()
        .kx_groups
        .iter()
        .map(|g| g.name())
        .collect();
    assert_eq!(priority_kx, default_kx);

    let cfg_strict = build_rustls_client_config_with_pqc(&cert.pem(), true).unwrap();
    let strict_kx: Vec<_> = cfg_strict
        .crypto_provider()
        .kx_groups
        .iter()
        .map(|g| g.name())
        .collect();
    assert_eq!(
        strict_kx,
        vec![
            NamedGroup::X25519MLKEM768,
            NamedGroup::secp256r1MLKEM768,
            NamedGroup::MLKEM1024,
            NamedGroup::MLKEM768,
        ]
    );

    let pg_cfg = PgStoreConfig::new(
        "postgres://postgres@127.0.0.1:5432/postgres",
        PgTlsMode::RustlsCaPem(cert.pem()),
    );
    assert!(!pg_cfg.pqc_strict);
    assert!(pg_cfg.with_pqc_strict(true).pqc_strict);
}

#[test]
fn pg_rustls_pqc_priority_and_strict_handshake() {
    let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
    let params = CertificateParams::new(vec!["postgres.internal".to_owned()]).unwrap();
    let cert = params.self_signed(&key).unwrap();
    let cfg_default = build_rustls_client_config(&cert.pem()).unwrap();
    let cfg_strict = build_rustls_client_config_with_pqc(&cert.pem(), true).unwrap();

    // Verify real TLS 1.3 key exchange behavior against both PQC and classical-only PG servers.
    let cert_der = CertificateDer::from_pem_slice(cert.pem().as_bytes()).unwrap();
    let key_der = PrivateKeyDer::from_pem_slice(key.serialize_pem().as_bytes()).unwrap();

    let mut pqc_provider = rustls::crypto::aws_lc_rs::default_provider();
    pqc_provider.kx_groups = nozdormu_proto::tls::PQC_KX_GROUPS.to_vec();
    let pqc_server = Arc::new(
        ServerConfig::builder_with_provider(Arc::new(pqc_provider))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![cert_der.clone()], key_der.clone_key())
            .unwrap(),
    );

    let mut classical_provider = rustls::crypto::aws_lc_rs::default_provider();
    classical_provider.kx_groups = nozdormu_proto::tls::CLASSICAL_KX_GROUPS.to_vec();
    let classical_server = Arc::new(
        ServerConfig::builder_with_provider(Arc::new(classical_provider))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![cert_der], key_der)
            .unwrap(),
    );

    // Both priority and strict PG clients negotiate X25519MLKEM768 with a PQC-capable server.
    assert_eq!(
        drive_in_memory_handshake(
            Arc::clone(&cfg_default),
            Arc::clone(&pqc_server),
            "postgres.internal"
        )
        .unwrap(),
        Some(NamedGroup::X25519MLKEM768)
    );
    assert_eq!(
        drive_in_memory_handshake(Arc::clone(&cfg_strict), pqc_server, "postgres.internal")
            .unwrap(),
        Some(NamedGroup::X25519MLKEM768)
    );

    // Priority PG client gracefully falls back to classical ECDHE against a classical-only PG
    // server, whereas pqc_strict = true rejects the classical-only server.
    let classical_kx = drive_in_memory_handshake(
        cfg_default,
        Arc::clone(&classical_server),
        "postgres.internal",
    )
    .unwrap();
    assert!(matches!(
        classical_kx,
        Some(NamedGroup::X25519 | NamedGroup::secp384r1 | NamedGroup::secp256r1)
    ));
    assert!(drive_in_memory_handshake(cfg_strict, classical_server, "postgres.internal").is_err());
}

#[test]
fn pg_ml_kem_1024_envelope_cipher_roundtrip() {
    let (cipher, key_bytes) = EnvelopeCipher::generate_kem_1024(1).unwrap();
    let restored = EnvelopeCipher::from_kem_1024_bytes(1, &key_bytes).unwrap();
    let aad = SecretAad::upstream_origin_mtls("pg-t1", "pg-pool-1");
    let blob = cipher
        .seal_text(aad, &SecretText::new("PG-ML-KEM-SECRET"))
        .unwrap();
    assert_eq!(
        blob.algorithm.as_deref(),
        Some(ALG_ML_KEM_1024_HKDF_SHA384_AES_256_GCM)
    );
    assert_eq!(
        restored.open_text(aad, &blob).unwrap().expose_secret(),
        "PG-ML-KEM-SECRET"
    );
}

#[allow(clippy::disallowed_methods)]
fn test_pg_dsn() -> Option<String> {
    std::env::var("NOZDORMU_TEST_PG_URL")
        .ok()
        .filter(|s| !s.trim().is_empty())
}

async fn verify_tenants_and_tokens(store: &PgCtrlStore) -> Result<(), StoreError> {
    let tenant = TenantConfig {
        certificates: None,
        id: TenantId::new("pg-t1"),
        name: "PG Tenant".to_owned(),
        enabled: true,
        created_at_ms: 1_000,
    };
    store.upsert_tenant(tenant.clone()).await?;
    assert_eq!(
        store.get_tenant(&TenantId::new("pg-t1")).await?,
        Some(tenant)
    );

    let admin = ApiTokenDto {
        id: "pg-admin".to_owned(),
        name: "pg-admin".to_owned(),
        role: ApiTokenRole::Admin,
        tenant_id: None,
        created_at_ms: 1_000,
        expires_at_ms: None,
    };
    assert!(
        store
            .ensure_bootstrap_admin_token(admin.clone(), sha256_bytes(b"pg-admin-secret"), 1_000)
            .await?
    );
    assert!(
        !store
            .ensure_bootstrap_admin_token(
                ApiTokenDto {
                    id: "pg-admin-2".to_owned(),
                    ..admin.clone()
                },
                sha256_bytes(b"pg-admin-secret-2"),
                1_000
            )
            .await?
    );
    assert_eq!(
        store.verify_token("pg-admin-secret", 2_000).await?,
        Some(admin)
    );
    Ok(())
}

async fn verify_revisions_and_listen_notify(
    store: &PgCtrlStore,
    cipher: &Arc<EnvelopeCipher>,
    notify_rx: &mut broadcast::Receiver<Revision>,
) {
    let mut handles = Vec::new();
    for i in 0..5u32 {
        let s = store.clone();
        let c = Arc::clone(cipher);
        handles.push(tokio::spawn(async move {
            let site_id = format!("pg-site-{i}");
            let encrypted_secret = c
                .seal_text(
                    SecretAad::site_url_auth("pg-t1", &site_id),
                    &SecretText::new(format!("secret-{i}")),
                )
                .ok()?;
            let site = SiteConfig {
                automatic_https: std::collections::BTreeMap::new(),
                id: SiteId::new(&site_id),
                tenant_id: TenantId::new("pg-t1"),
                hosts: vec![format!("{site_id}.example.com")],
                upstream_pool: UpstreamPoolId::new("pool-1"),
                origin_shield: None,
                cache_policy: CachePolicyConfig::default(),
                rules: Vec::new(),
                acl: IpAclConfig::default(),
                rate_limit: None,
                url_auth: Some(UrlAuthConfig {
                    secret_id: "k1".to_owned(),
                    encrypted_secret,
                    ttl_secs: 60,
                    param_name: "sig".to_owned(),
                    sign_mode: UrlAuthMode::HmacSha256Hex,
                }),
                compression: CompressionConfig::default(),
                waf: SiteWafBinding::default(),
                h3_alt_svc: false,
            };
            s.upsert_site(site).await.ok()
        }));
    }
    let mut revs = Vec::new();
    for h in handles {
        if let Ok(Some(r)) = h.await {
            revs.push(r.as_u64());
        }
    }
    revs.sort_unstable();
    assert_eq!(revs, vec![1, 2, 3, 4, 5]);

    let mut notified = Vec::new();
    for _ in 0..5 {
        if let Ok(Ok(rev)) = tokio::time::timeout(Duration::from_secs(5), notify_rx.recv()).await {
            notified.push(rev.as_u64());
        }
    }
    notified.sort_unstable();
    assert_eq!(notified, vec![1, 2, 3, 4, 5]);
}

async fn verify_join_tokens_and_leases(store: &PgCtrlStore) -> Result<(), StoreError> {
    store
        .create_join_token(CreateJoinToken {
            role: nozdormu_proto::NodeRole::Dns,
            token_id: "pg-jt-race".to_owned(),
            token_sha256: sha256_bytes(b"pg-race-secret"),
            node_id: None,
            created_at_ms: 1_000,
            expires_at_ms: 60_000,
        })
        .await?;
    let ca = zilliax::Authority::generate(
        "test",
        zilliax::Algorithm::P256,
        time::OffsetDateTime::now_utc(),
    )
    .unwrap();
    let scope = nozdormu_ctrl_store::AuthorityScope::Cluster;
    let state = nozdormu_ctrl_store::AuthorityState {
        current: scope.seal_authority(&ca, &EnvelopeCipher::new(1, [1; 32])?)?,
        overlap: None,
    };
    store.exchange_authority(scope, None, state).await?;
    let issuer = Arc::new(ca.issuer);
    let mut race_handles = Vec::new();
    for i in 0..8u32 {
        let s = store.clone();
        let issuer = issuer.clone();
        race_handles.push(tokio::spawn(async move {
            use nozdormu_ctrl_store::{NodeRequest, NodeUpdate};
            let node_id = NodeId::new(format!("pg-node-{i}"));
            let identity = zilliax::Identity::new(zilliax::Profile::Client)
                .with_uri(node_id.identity_uri())
                .unwrap();
            let csr = zilliax::SigningRequest::new(&identity).unwrap();
            let request = NodeRequest::new(
                nozdormu_proto::NodeRole::Dns,
                format!("op{i}"),
                csr.csr,
                issuer,
                move |signer, csr| signer.sign(&identity, csr, time::OffsetDateTime::now_utc()),
            );
            s.update_node(
                &node_id,
                NodeUpdate::Enroll {
                    token_sha256: sha256_bytes(b"pg-race-secret"),
                    request,
                    now_ms: 2_000,
                },
            )
            .await
        }));
    }
    let mut wins = 0usize;
    let mut already_used = 0usize;
    for h in race_handles {
        if let Ok(res) = h.await {
            match res {
                Ok(_) => wins += 1,
                Err(StoreError::JoinTokenAlreadyUsed) => already_used += 1,
                Err(other) => return Err(other),
            }
        }
    }
    assert_eq!(wins, 1);
    assert_eq!(already_used, 7);
    assert_eq!(
        store
            .list_join_tokens()
            .await?
            .into_iter()
            .find(|t| t.token_id == "pg-jt-race")
            .unwrap()
            .role,
        nozdormu_proto::NodeRole::Dns
    );

    assert!(
        store
            .try_acquire_named_lease("ctrl-leader", "pg-a", 10, 1_000)
            .await?
    );
    assert!(
        !store
            .try_acquire_named_lease("ctrl-leader", "pg-b", 10, 5_000)
            .await?
    );
    assert!(
        store
            .try_acquire_named_lease("ctrl-leader", "pg-b", 10, 11_000)
            .await?
    );
    assert!(store.release_lease("ctrl-leader", "pg-b").await?);
    Ok(())
}

#[tokio::test]
async fn pg_live_crud_revisions_leases_concurrency_and_listen_notify() {
    let Some(dsn) = test_pg_dsn() else {
        return;
    };

    let cipher = Arc::new(EnvelopeCipher::new(1, [0x77u8; 32]).unwrap());
    let store = PgCtrlStore::connect(PgStoreConfig::new(dsn.clone(), PgTlsMode::Disable))
        .await
        .unwrap();
    let store2 = PgCtrlStore::connect(PgStoreConfig::new(dsn, PgTlsMode::Disable))
        .await
        .unwrap();
    let mut notify_rx = store2.subscribe_pg_notifications();

    verify_tenants_and_tokens(&store).await.unwrap();
    verify_revisions_and_listen_notify(&store, &cipher, &mut notify_rx).await;

    assert_eq!(store.current_revision().await.unwrap(), Revision::new(5));
    let snap = store.build_edge_snapshot(&cipher).await.unwrap();
    assert_eq!(snap.revision, Revision::new(5));
    assert_eq!(snap.sites.len(), 5);
    assert!(matches!(
        store.list_events_since(Revision::new(2), &cipher).await.unwrap(),
        DeltaResult::Deltas(evs) if evs.len() == 3
    ));
    assert_eq!(
        store
            .compact_changelog_before(Revision::new(4))
            .await
            .unwrap(),
        3
    );
    assert_eq!(
        store
            .list_events_since(Revision::new(2), &cipher)
            .await
            .unwrap(),
        DeltaResult::SnapshotRequired
    );

    verify_join_tokens_and_leases(&store).await.unwrap();

    let (kem_cipher, _) = EnvelopeCipher::generate_kem_1024(1).unwrap();
    let kem_pool = UpstreamPoolConfig {
        id: UpstreamPoolId::new("pg-kem-pool"),
        tenant_id: TenantId::new("pg-t1"),
        endpoints: vec![UpstreamEndpoint {
            addr: "127.0.0.1:9443".to_owned(),
            weight: 100,
            tls: true,
        }],
        lb_policy: LbPolicy::P2cEwma,
        health_check: HealthCheckConfig::default(),
        origin_sni: Some("origin.pg.internal".to_owned()),
        origin_mtls: Some(EncryptedOriginMtls::External {
            client_cert_pem: "PG-CLIENT-CERT".to_owned(),
            encrypted_client_key: kem_cipher
                .seal_text(
                    SecretAad::upstream_origin_mtls("pg-t1", "pg-kem-pool"),
                    &SecretText::new("PG-KEM-ORIGIN-KEY"),
                )
                .unwrap(),
            ca_pem: None,
        }),
        pqc_strict: true,
    };
    store.upsert_upstream_pool(kem_pool).await.unwrap();
    let pool_fetched = store
        .get_upstream_pool(&UpstreamPoolId::new("pg-kem-pool"))
        .await
        .unwrap()
        .unwrap();
    assert!(pool_fetched.pqc_strict);
    let decrypted_key = kem_cipher
        .open_text(
            SecretAad::upstream_origin_mtls("pg-t1", "pg-kem-pool"),
            pool_fetched
                .origin_mtls
                .as_ref()
                .unwrap()
                .client()
                .unwrap()
                .1,
        )
        .unwrap();
    assert_eq!(decrypted_key.expose_secret(), "PG-KEM-ORIGIN-KEY");

    verify_pg_dns_crud_changelog_and_listen_notify(&store, &store2, &mut notify_rx)
        .await
        .unwrap();
}

#[allow(clippy::too_many_lines)]
async fn verify_pg_dns_crud_changelog_and_listen_notify(
    store: &PgCtrlStore,
    store2: &PgCtrlStore,
    edge_notify_rx: &mut broadcast::Receiver<Revision>,
) -> Result<(), StoreError> {
    // Drain any prior Edge notifications (e.g. from `upsert_upstream_pool(kem_pool)`) before
    // verifying that DNS `"dns:<rev>"` notifications do not leak into `edge_notify_rx`.
    while tokio::time::timeout(Duration::from_millis(50), edge_notify_rx.recv())
        .await
        .is_ok()
    {}

    let mut dns_notify_rx = store2.subscribe_pg_dns_notifications();
    let (kem_cipher, _) = EnvelopeCipher::generate_kem_1024(1)?;

    let edge_rev_before = store.current_revision().await?;
    assert_eq!(store.current_dns_revision().await?, Revision::ZERO);

    let zone = DnsZoneConfig {
        id: DnsZoneId::new("pg-zone-1"),
        tenant_id: TenantId::new("pg-t1"),
        origin: "pg-example.com".to_owned(),
        primary_ns: "ns1.pg-example.com".to_owned(),
        admin_mbox: "hostmaster.pg-example.com".to_owned(),
        soa_serial: 2_026_121_501,
        refresh_secs: 3600,
        retry_secs: 600,
        expire_secs: 86400,
        minimum_ttl_secs: 60,
        ns_records: vec!["ns1.pg-example.com".to_owned()],
        dnssec_enabled: true,
        enabled: true,
    };
    let r1 = store.upsert_dns_zone(zone.clone()).await?;
    assert_eq!(r1, Revision::new(1));
    let notified_r1 = tokio::time::timeout(Duration::from_secs(5), dns_notify_rx.recv())
        .await
        .map_err(|_| StoreError::InvalidInput("dns notify timeout".to_owned()))?
        .map_err(|e| StoreError::InvalidInput(e.to_string()))?;
    assert_eq!(notified_r1, Revision::new(1));
    // Edge notify channel must NOT receive DNS "dns:<rev>" notifications.
    assert!(
        tokio::time::timeout(Duration::from_millis(100), edge_notify_rx.recv())
            .await
            .is_err()
    );
    assert_eq!(store.current_revision().await?, edge_rev_before);

    let rec = DnsRecordConfig {
        id: DnsRecordId::new("pg-rec-1"),
        zone_id: zone.id.clone(),
        tenant_id: TenantId::new("pg-t1"),
        name: "api".to_owned(),
        ttl: 60,
        geo_view: None,
        asn_filter: Vec::new(),
        enabled: true,
        data: DnsRecordData::A(std::net::Ipv4Addr::new(192, 0, 2, 42)),
    };
    let r2 = store.upsert_dns_record(rec).await?;
    assert_eq!(r2, Revision::new(2));

    let ksk_id = DnssecKeyMaterial::format_key_id(&zone.id, true, 4242);
    let pk_bytes = vec![0x5Au8; 64];
    let ksk = DnssecKeyMaterial {
        key_id: ksk_id.clone(),
        zone_id: zone.id.clone(),
        tenant_id: zone.tenant_id.clone(),
        key_tag: 4242,
        algorithm: 13,
        is_ksk: true,
        active: true,
        dnskey_rdata: vec![0x01, 0x01, 0x03, 13],
        ds_sha256_digest: [0xCC; 32],
        encrypted_private_key: kem_cipher
            .seal(SecretAad::dnssec_key("pg-t1", &ksk_id), &pk_bytes)?,
    };
    let r3 = store.upsert_dnssec_key(ksk).await?;
    assert_eq!(r3, Revision::new(3));

    let pool = GslbPoolConfig {
        id: GslbPoolId::new("pg-gslb-1"),
        tenant_id: TenantId::new("pg-t1"),
        endpoints: vec![GslbEndpoint {
            id: "pg-ep1".to_owned(),
            ipv4: Some(std::net::Ipv4Addr::new(198, 51, 100, 9)),
            ipv6: None,
            node_id: Some(NodeId::new("pg-node-0")),
            country: Some("CN".to_owned()),
            region: None,
            lat_e7: 312_304_000,
            lon_e7: 1_214_737_000,
            asns: vec![4134],
            isp_tags: Vec::new(),
            weight: 100,
            max_conns: 500,
            probe_port: None,
            probe_tls: false,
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
    let r4 = store.upsert_gslb_pool(pool).await?;
    assert_eq!(r4, Revision::new(4));

    let geo = GeoOverrideRule {
        id: "pg-geo-1".to_owned(),
        cidr: "198.51.100.0/24".to_owned(),
        country: Some("JP".to_owned()),
        region: None,
        asn: Some(2516),
        isp_tag: None,
        lat_e7: None,
        lon_e7: None,
    };
    let r5 = store.upsert_geo_override(geo).await?;
    assert_eq!(r5, Revision::new(5));

    let snap = store.build_dns_snapshot(&kem_cipher).await?;
    assert_eq!(snap.revision, Revision::new(5));
    assert_eq!(snap.zones.len(), 1);
    assert_eq!(snap.records.len(), 1);
    assert_eq!(snap.gslb_pools.len(), 1);
    assert_eq!(snap.geo_overrides.len(), 1);
    assert_eq!(snap.dnssec_keys.len(), 1);
    assert_eq!(
        snap.dnssec_keys[0].private_key_pkcs8_der.as_slice(),
        pk_bytes
    );

    let DnsDeltaResult::Deltas(deltas) = store
        .list_dns_events_since(Revision::new(1), &kem_cipher)
        .await?
    else {
        panic!("expected PG DNS deltas");
    };
    assert_eq!(deltas.len(), 4);
    assert!(matches!(deltas[1].op, DnsConfigDeltaOp::UpsertDnssecKey(_)));

    let r6 = store.delete_dns_zone(&zone.id).await?;
    assert_eq!(r6, Some(Revision::new(6)));
    assert_eq!(store.list_dns_zones(None).await?, Vec::new());
    assert_eq!(store.list_dns_records(None, None).await?, Vec::new());
    assert_eq!(store.list_dnssec_keys(None).await?, Vec::new());

    assert_eq!(
        store.compact_dns_changelog_before(Revision::new(4)).await?,
        3
    );
    assert_eq!(
        store
            .list_dns_events_since(Revision::new(2), &kem_cipher)
            .await?,
        DnsDeltaResult::SnapshotRequired
    );
    Ok(())
}
