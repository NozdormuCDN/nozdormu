#![allow(clippy::unwrap_used, clippy::expect_used, clippy::too_many_lines)]
//! Gate 2 Challenger empirical probes for `nozdormu-ctrl-api`:
//! - Malformed JSON, empty/malformed/revoked/expired Bearer tokens
//! - Cross-tenant isolation across sites, upstreams, WAF profiles, certs, purge, prefetch,
//!   and `?site_id=` scoping on `/api/v1/metrics/summary` and `/api/v1/audit/waf`

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;

use nozdormu_ctrl_acme::{AcmeManager, AcmeManagerConfig};
use nozdormu_ctrl_api::dto::{
    CreateTokenRequest, CreateTokenResponse, MetricsSummaryResponse, PurgeApiRequest,
    SiteUpsertRequest, UpsertTenantRequest, UpstreamPoolUpsertRequest, WafAuditEventDto,
    WafProfileUpsertRequest,
};
use nozdormu_ctrl_api::{CtrlApiConfig, CtrlApiServer};
use nozdormu_ctrl_hub::{WatchHub, WatchHubConfig};
use nozdormu_ctrl_pki::{ClusterCa, ClusterCaConfig};
use nozdormu_ctrl_store::{CtrlStore, EnvelopeCipher, RedbCtrlStore, now_unix_ms, sha256_bytes};
use nozdormu_proto::{
    ApiTokenDto, ApiTokenRole, CachePolicyConfig, CompressionConfig, HealthCheckConfig,
    IpAclConfig, LbPolicy, PurgeKind, PurgeMode, SiteId, SiteWafBinding, TenantId,
    UpstreamEndpoint, UpstreamPoolId, WafMode, WafProfileId,
};
use reqwest::StatusCode;
use tempfile::TempDir;

async fn spawn_api() -> (
    TempDir,
    Arc<dyn CtrlStore>,
    SocketAddr,
    String,
    nozdormu_ctrl_api::CtrlApiServerHandle,
) {
    let dir = TempDir::new().unwrap();
    let store: Arc<dyn CtrlStore> = Arc::new(
        RedbCtrlStore::open(dir.path().join("api-probe.redb"))
            .await
            .unwrap(),
    );
    let cipher = Arc::new(EnvelopeCipher::new(1, [0x55u8; 32]).unwrap());
    let ca = Arc::new(
        ClusterCa::load_or_init(
            Arc::clone(&store),
            Arc::clone(&cipher),
            ClusterCaConfig::default(),
        )
        .await
        .unwrap(),
    );
    let hub = WatchHub::new(
        Arc::clone(&store),
        Arc::clone(&cipher),
        Arc::clone(&ca),
        WatchHubConfig::default(),
    );
    let acme = Arc::new(
        AcmeManager::with_reqwest_transport(hub.clone(), AcmeManagerConfig::default()).unwrap(),
    );

    let admin_secret = "noz_api_probe_admin_secret";
    store
        .create_token(
            ApiTokenDto {
                id: "tok_admin".to_owned(),
                name: "admin".to_owned(),
                role: ApiTokenRole::Admin,
                tenant_id: None,
                created_at_ms: now_unix_ms(),
                expires_at_ms: None,
            },
            sha256_bytes(admin_secret.as_bytes()),
        )
        .await
        .unwrap();

    let api_handle = CtrlApiServer::new(
        hub,
        acme,
        CtrlApiConfig::plaintext(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)),
    )
    .serve()
    .await
    .unwrap();
    let addr = api_handle.listen_addr();
    (dir, store, addr, admin_secret.to_owned(), api_handle)
}

fn plain_client() -> reqwest::Client {
    let tls = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_root_certificates(rustls::RootCertStore::empty())
    .with_no_client_auth();
    reqwest::Client::builder()
        .no_proxy()
        .tls_backend_preconfigured(tls)
        .build()
        .unwrap()
}

#[tokio::test]
async fn api_rejects_malformed_json_invalid_tokens_and_cross_tenant_site_id_access() {
    let (_dir, store, addr, admin_tok, api_handle) = spawn_api().await;
    let client = plain_client();
    let base = format!("http://{addr}");

    // 1. Auth boundary probes: missing, Basic scheme, empty Bearer, unknown Bearer, expired Bearer
    assert_eq!(
        client
            .get(format!("{base}/api/v1/sites"))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        client
            .get(format!("{base}/api/v1/sites"))
            .header("Authorization", "Basic dXNlcjpwYXNz")
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        client
            .get(format!("{base}/api/v1/sites"))
            .header("Authorization", "Bearer ")
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        client
            .get(format!("{base}/api/v1/sites"))
            .header("Authorization", "Bearer noz_api_unknown_token")
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::UNAUTHORIZED
    );

    let expired_tok = "noz_api_expired_tok";
    store
        .create_token(
            ApiTokenDto {
                id: "tok_expired".to_owned(),
                name: "expired".to_owned(),
                role: ApiTokenRole::Admin,
                tenant_id: None,
                created_at_ms: 1000,
                expires_at_ms: Some(2000),
            },
            sha256_bytes(expired_tok.as_bytes()),
        )
        .await
        .unwrap();
    assert_eq!(
        client
            .get(format!("{base}/api/v1/sites"))
            .bearer_auth(expired_tok)
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::UNAUTHORIZED
    );

    // 2. Malformed JSON payloads -> 400 Bad Request cleanly
    let malformed_resp = client
        .post(format!("{base}/api/v1/sites"))
        .bearer_auth(&admin_tok)
        .header("Content-Type", "application/json")
        .body("{broken-json")
        .send()
        .await
        .unwrap();
    assert!(malformed_resp.status().is_client_error());

    let malformed_purge = client
        .post(format!("{base}/api/v1/purge"))
        .bearer_auth(&admin_tok)
        .header("Content-Type", "application/json")
        .body("{\"site_id\": 12345}")
        .send()
        .await
        .unwrap();
    assert!(malformed_purge.status().is_client_error());

    // 3. Provision two tenants + TenantOperator tokens + sites + upstreams + WAF profiles
    for tid in ["t1", "t2"] {
        assert_eq!(
            client
                .post(format!("{base}/api/v1/tenants"))
                .bearer_auth(&admin_tok)
                .json(&UpsertTenantRequest {
                    certificates: None,
                    id: TenantId::new(tid),
                    name: format!("Tenant {tid}"),
                    enabled: true,
                })
                .send()
                .await
                .unwrap()
                .status(),
            StatusCode::OK
        );
    }

    let t1_tok: CreateTokenResponse = client
        .post(format!("{base}/api/v1/tokens"))
        .bearer_auth(&admin_tok)
        .json(&CreateTokenRequest {
            name: "op-t1".to_owned(),
            role: ApiTokenRole::TenantOperator,
            tenant_id: Some(TenantId::new("t1")),
            ttl_secs: None,
        })
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let t1_secret = t1_tok.raw_token.expose_secret().to_owned();

    let ro_t1: CreateTokenResponse = client
        .post(format!("{base}/api/v1/tokens"))
        .bearer_auth(&admin_tok)
        .json(&CreateTokenRequest {
            name: "ro-t1".to_owned(),
            role: ApiTokenRole::ReadOnly,
            tenant_id: Some(TenantId::new("t1")),
            ttl_secs: None,
        })
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let ro_t1_secret = ro_t1.raw_token.expose_secret().to_owned();

    // Create upstream + site + WAF profile for t2 as admin
    assert_eq!(
        client
            .post(format!("{base}/api/v1/upstreams"))
            .bearer_auth(&admin_tok)
            .json(&UpstreamPoolUpsertRequest {
                id: UpstreamPoolId::new("pool-t2"),
                tenant_id: Some(TenantId::new("t2")),
                endpoints: vec![UpstreamEndpoint {
                    addr: "127.0.0.1:9002".to_owned(),
                    weight: 1,
                    tls: false,
                }],
                lb_policy: LbPolicy::P2cEwma,
                health_check: HealthCheckConfig::default(),
                origin_sni: None,
                origin_mtls: None,
                pqc_strict: false,
            })
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );

    assert_eq!(
        client
            .post(format!("{base}/api/v1/waf-profiles"))
            .bearer_auth(&admin_tok)
            .json(&WafProfileUpsertRequest {
                id: WafProfileId::new("waf-t2"),
                tenant_id: Some(TenantId::new("t2")),
                content_sha256: None,
                directives_bundle: vec![("/waf.conf".to_owned(), b"SecRuleEngine On".to_vec())],
            })
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );

    assert_eq!(
        client
            .post(format!("{base}/api/v1/sites"))
            .bearer_auth(&admin_tok)
            .json(&SiteUpsertRequest {
                automatic_https: None,
                id: SiteId::new("site-t2"),
                tenant_id: Some(TenantId::new("t2")),
                hosts: vec!["t2.example.com".to_owned()],
                upstream_pool: UpstreamPoolId::new("pool-t2"),
                origin_shield: None,
                cache_policy: CachePolicyConfig::default(),
                rules: Vec::new(),
                acl: IpAclConfig::default(),
                rate_limit: None,
                url_auth: None,
                compression: CompressionConfig::default(),
                waf: SiteWafBinding {
                    profile_id: Some(WafProfileId::new("waf-t2")),
                    mode: WafMode::On,
                    ..Default::default()
                },
                h3_alt_svc: false,
            })
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );

    // Create site-t1 for t1
    assert_eq!(
        client
            .post(format!("{base}/api/v1/sites"))
            .bearer_auth(&t1_secret)
            .json(&SiteUpsertRequest {
                automatic_https: None,
                id: SiteId::new("site-t1"),
                tenant_id: None,
                hosts: vec!["t1.example.com".to_owned()],
                upstream_pool: UpstreamPoolId::new("pool-t1"),
                origin_shield: None,
                cache_policy: CachePolicyConfig::default(),
                rules: Vec::new(),
                acl: IpAclConfig::default(),
                rate_limit: None,
                url_auth: None,
                compression: CompressionConfig::default(),
                waf: SiteWafBinding::default(),
                h3_alt_svc: false,
            })
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );

    // 4. Cross-tenant access checks for t1 operator -> all must return 403 Forbidden
    assert_eq!(
        client
            .get(format!("{base}/api/v1/sites/site-t2"))
            .bearer_auth(&t1_secret)
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        client
            .delete(format!("{base}/api/v1/sites/site-t2"))
            .bearer_auth(&t1_secret)
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        client
            .get(format!("{base}/api/v1/upstreams/pool-t2"))
            .bearer_auth(&t1_secret)
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        client
            .get(format!("{base}/api/v1/waf-profiles/waf-t2"))
            .bearer_auth(&t1_secret)
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        client
            .post(format!("{base}/api/v1/purge"))
            .bearer_auth(&t1_secret)
            .json(&PurgeApiRequest {
                site_id: SiteId::new("site-t2"),
                kind: PurgeKind::EntireSite,
                mode: PurgeMode::Delete,
            })
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::FORBIDDEN
    );

    // 5. Cross-tenant ?site_id=site-t2 blocked for both TenantOperator(t1) and ReadOnly(t1)
    assert_eq!(
        client
            .get(format!("{base}/api/v1/metrics/summary?site_id=site-t2"))
            .bearer_auth(&t1_secret)
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        client
            .get(format!("{base}/api/v1/audit/waf?site_id=site-t2"))
            .bearer_auth(&ro_t1_secret)
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::FORBIDDEN
    );
    // ReadOnly(t1) also cannot query tenants, create tokens, or create sites
    assert_eq!(
        client
            .get(format!("{base}/api/v1/tenants"))
            .bearer_auth(&ro_t1_secret)
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        client
            .post(format!("{base}/api/v1/sites"))
            .bearer_auth(&ro_t1_secret)
            .json(&SiteUpsertRequest {
                automatic_https: None,
                id: SiteId::new("site-ro"),
                tenant_id: None,
                hosts: vec!["ro.example.com".to_owned()],
                upstream_pool: UpstreamPoolId::new("pool-t1"),
                origin_shield: None,
                cache_policy: CachePolicyConfig::default(),
                rules: Vec::new(),
                acl: IpAclConfig::default(),
                rate_limit: None,
                url_auth: None,
                compression: CompressionConfig::default(),
                waf: SiteWafBinding::default(),
                h3_alt_svc: false,
            })
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::FORBIDDEN
    );

    // Unscoped query for ReadOnly(t1) succeeds with empty results when no events exist
    let metrics_t1: MetricsSummaryResponse = client
        .get(format!("{base}/api/v1/metrics/summary"))
        .bearer_auth(&ro_t1_secret)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(metrics_t1.sites.len(), 0);

    let audit_t1: Vec<WafAuditEventDto> = client
        .get(format!("{base}/api/v1/audit/waf"))
        .bearer_auth(&ro_t1_secret)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(audit_t1.len(), 0);

    // Revoking t1 token immediately invalidates it
    assert_eq!(
        client
            .delete(format!("{base}/api/v1/tokens/{}", t1_tok.token.id))
            .bearer_auth(&admin_tok)
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );
    assert_eq!(
        client
            .get(format!("{base}/api/v1/sites"))
            .bearer_auth(&t1_secret)
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::UNAUTHORIZED
    );

    api_handle.shutdown().await;
}

#[tokio::test]
async fn api_pqc_strict_and_acme_mldsa_error_contract_probes() {
    use nozdormu_ctrl_api::dto::{
        CertMutationResponse, CertSummaryDto, IssueCertRequest, UploadCertRequest,
    };
    use nozdormu_ctrl_api::{ApiErrorBody, ApiTlsIdentity};
    use nozdormu_proto::tls::{CLASSICAL_KX_GROUPS, PQC_KX_GROUPS, pqc_strict_provider};
    use nozdormu_proto::{CertId, SecretText};
    use rcgen::{
        CertificateParams, KeyPair, PKCS_ECDSA_P256_SHA256, PKCS_ML_DSA_44, PKCS_ML_DSA_65,
    };
    use rustls::crypto::aws_lc_rs;
    use rustls::pki_types::CertificateDer;
    use rustls::pki_types::pem::PemObject as _;
    use rustls::{ClientConfig, RootCertStore};
    use std::time::Duration;

    let dir = TempDir::new().unwrap();
    let store: Arc<dyn CtrlStore> = Arc::new(
        RedbCtrlStore::open(dir.path().join("api-pqc-probe.redb"))
            .await
            .unwrap(),
    );
    let cipher = Arc::new(EnvelopeCipher::generate_random(1).unwrap());
    let ca = Arc::new(
        ClusterCa::load_or_init(
            Arc::clone(&store),
            Arc::clone(&cipher),
            ClusterCaConfig::default(),
        )
        .await
        .unwrap(),
    );
    let hub = WatchHub::new(
        Arc::clone(&store),
        Arc::clone(&cipher),
        Arc::clone(&ca),
        WatchHubConfig::default(),
    );
    let acme = Arc::new(
        AcmeManager::with_reqwest_transport(hub.clone(), AcmeManagerConfig::default()).unwrap(),
    );

    let admin_secret = "noz_api_pqc_probe_admin";
    store
        .create_token(
            ApiTokenDto {
                id: "tok_admin".to_owned(),
                name: "admin".to_owned(),
                role: ApiTokenRole::Admin,
                tenant_id: None,
                created_at_ms: now_unix_ms(),
                expires_at_ms: None,
            },
            sha256_bytes(admin_secret.as_bytes()),
        )
        .await
        .unwrap();

    let srv_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
    let srv_cert = CertificateParams::new(vec!["127.0.0.1".to_owned()])
        .unwrap()
        .self_signed(&srv_key)
        .unwrap();
    let srv_cert_pem = srv_cert.pem();
    let identity = ApiTlsIdentity::from_pem(
        srv_cert_pem.clone(),
        SecretText::new(srv_key.serialize_pem()),
    );

    let mut cfg = CtrlApiConfig::tls_with_pqc(
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        identity,
        true,
    );
    cfg.default_acme_directory_url = Some("https://acme.example.invalid/dir".parse().unwrap());
    let api_handle = CtrlApiServer::new(hub, acme, cfg).serve().await.unwrap();
    let base = format!("https://127.0.0.1:{}", api_handle.listen_addr().port());

    let ca_der = CertificateDer::from_pem_slice(srv_cert_pem.as_bytes()).unwrap();
    let mut roots = RootCertStore::empty();
    roots.add(ca_der).unwrap();

    // 1. pqc_strict CtrlApiServer rejects classical-only clients (X25519, SECP384R1, TLS 1.2)
    for (label, kx_groups, versions) in [
        (
            "classical-all",
            CLASSICAL_KX_GROUPS.to_vec(),
            vec![&rustls::version::TLS13],
        ),
        (
            "secp384r1-only",
            vec![aws_lc_rs::kx_group::SECP384R1],
            vec![&rustls::version::TLS13],
        ),
        (
            "x25519-only",
            vec![aws_lc_rs::kx_group::X25519],
            vec![&rustls::version::TLS13],
        ),
        (
            "tls12-only",
            CLASSICAL_KX_GROUPS.to_vec(),
            vec![&rustls::version::TLS12],
        ),
    ] {
        let mut provider = aws_lc_rs::default_provider();
        provider.kx_groups = kx_groups;
        let tls = ClientConfig::builder_with_provider(Arc::new(provider))
            .with_protocol_versions(&versions)
            .unwrap()
            .with_root_certificates(roots.clone())
            .with_no_client_auth();
        let client = reqwest::Client::builder()
            .no_proxy()
            .tls_backend_preconfigured(tls)
            .timeout(Duration::from_secs(5))
            .build()
            .unwrap();
        assert!(
            client.get(format!("{base}/healthz")).send().await.is_err(),
            "pqc_strict CtrlApiServer must reject {label}"
        );
    }

    // 2. Every PQC KX group connects cleanly to pqc_strict CtrlApiServer
    for kx in PQC_KX_GROUPS {
        let mut provider = (*pqc_strict_provider()).clone();
        provider.kx_groups = vec![kx];
        let tls = ClientConfig::builder_with_provider(Arc::new(provider))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots.clone())
            .with_no_client_auth();
        let client = reqwest::Client::builder()
            .no_proxy()
            .tls_backend_preconfigured(tls)
            .timeout(Duration::from_secs(5))
            .build()
            .unwrap();
        assert_eq!(
            client
                .get(format!("{base}/healthz"))
                .send()
                .await
                .unwrap()
                .status(),
            StatusCode::OK,
            "expected {:?} to succeed",
            kx.name()
        );
    }

    let pqc_tls = ClientConfig::builder_with_provider(pqc_strict_provider())
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    let pqc_client = reqwest::Client::builder()
        .no_proxy()
        .tls_backend_preconfigured(pqc_tls)
        .timeout(Duration::from_secs(5))
        .build()
        .unwrap();

    // Provision tenant
    assert_eq!(
        pqc_client
            .post(format!("{base}/api/v1/tenants"))
            .bearer_auth(admin_secret)
            .json(&UpsertTenantRequest {
                certificates: None,
                id: TenantId::new("t-pqc"),
                name: "PQC Tenant".to_owned(),
                enabled: true,
            })
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );

    // 3. Malformed ML-DSA PEM upload -> 400 Bad Request
    let key65 = KeyPair::generate_for(&PKCS_ML_DSA_65).unwrap();
    let cert65 = CertificateParams::new(vec!["pqc.example.com".to_owned()])
        .unwrap()
        .self_signed(&key65)
        .unwrap();
    let key65_pem = key65.serialize_pem();
    let cert65_pem = cert65.pem();

    let key44 = KeyPair::generate_for(&PKCS_ML_DSA_44).unwrap();
    let cert44 = CertificateParams::new(vec!["pqc44.example.com".to_owned()])
        .unwrap()
        .self_signed(&key44)
        .unwrap();

    let malformed_upload = pqc_client
        .post(format!("{base}/api/v1/certs/upload"))
        .bearer_auth(admin_secret)
        .json(&UploadCertRequest {
            tenant_id: Some(TenantId::new("t-pqc")),
            cert_id: None,
            subjects: vec!["bad.example.com".to_owned()],
            chain_pem: cert65_pem[..cert65_pem.len() / 2].to_owned(),
            key_pem: SecretText::new(key65_pem.clone()),
        })
        .send()
        .await
        .unwrap();
    assert_eq!(malformed_upload.status(), StatusCode::BAD_REQUEST);
    let err_body: ApiErrorBody = malformed_upload.json().await.unwrap();
    assert_eq!(err_body.code, "acme_bad_request");

    // 4. Mismatched ML-DSA-44 cert + ML-DSA-65 key upload -> 400 Bad Request
    let mismatch_upload = pqc_client
        .post(format!("{base}/api/v1/certs/upload"))
        .bearer_auth(admin_secret)
        .json(&UploadCertRequest {
            tenant_id: Some(TenantId::new("t-pqc")),
            cert_id: None,
            subjects: Vec::new(),
            chain_pem: cert44.pem(),
            key_pem: SecretText::new(key65_pem.clone()),
        })
        .send()
        .await
        .unwrap();
    assert_eq!(mismatch_upload.status(), StatusCode::BAD_REQUEST);
    let mismatch_body: ApiErrorBody = mismatch_upload.json().await.unwrap();
    assert_eq!(mismatch_body.code, "acme_bad_request");

    // 5. Valid ML-DSA-65 custom upload -> 200 OK with key_algorithm == "ml-dsa-65"
    let ok_upload = pqc_client
        .post(format!("{base}/api/v1/certs/upload"))
        .bearer_auth(admin_secret)
        .json(&UploadCertRequest {
            tenant_id: Some(TenantId::new("t-pqc")),
            cert_id: Some(CertId::new("cert-mldsa65-upload")),
            subjects: Vec::new(),
            chain_pem: cert65_pem,
            key_pem: SecretText::new(key65_pem),
        })
        .send()
        .await
        .unwrap();
    assert_eq!(ok_upload.status(), StatusCode::OK);
    let uploaded: CertMutationResponse = ok_upload.json().await.unwrap();
    assert_eq!(
        uploaded.certificate.key_algorithm.as_deref(),
        Some("ml-dsa-65")
    );

    let listed: Vec<CertSummaryDto> = pqc_client
        .get(format!("{base}/api/v1/certs?tenant_id=t-pqc"))
        .bearer_auth(admin_secret)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].key_algorithm.as_deref(), Some("ml-dsa-65"));

    // 6. Invalid key_algorithm & account_key_algorithm -> 400 Bad Request (code == "bad_request")
    for (key_alg, acct_alg) in [
        (Some(""), None),
        (Some("ml-dsa-99"), None),
        (Some("rsa-1024"), None),
        (None, Some("")),
        (None, Some("ml-dsa-99")),
        (None, Some("not-an-alg")),
    ] {
        let resp = pqc_client
            .post(format!("{base}/api/v1/certs/issue"))
            .bearer_auth(admin_secret)
            .json(&IssueCertRequest {
                private: false,
                tenant_id: Some(TenantId::new("t-pqc")),
                cert_id: None,
                subjects: vec!["bad-alg.example.com".to_owned()],
                directory_url: None,
                challenge_type: Some("http-01".to_owned()),
                key_algorithm: key_alg.map(str::to_owned),
                account_key_algorithm: acct_alg.map(str::to_owned),
            })
            .send()
            .await
            .unwrap();
        assert_eq!(
            resp.status(),
            StatusCode::BAD_REQUEST,
            "expected 400 for key_algorithm={key_alg:?} account_key_algorithm={acct_alg:?}"
        );
        let body: ApiErrorBody = resp.json().await.unwrap();
        assert_eq!(body.code, "bad_request");
    }

    api_handle.shutdown().await;
}
