#![allow(clippy::unwrap_used, clippy::expect_used, clippy::too_many_lines)]
//! Integration tests for `nozdormu-ctrl-api`: RBAC isolation, full CRUD, WatchHub revision
//! bumps, purge/prefetch, node management, metrics/WAF audit queries, and TLS serving.

#[path = "../../nozdormu-ctrl-pki/tests/support/mod.rs"]
mod support;

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use nozdormu_ctrl_acme::{AcmeManager, AcmeManagerConfig};
use nozdormu_ctrl_api::dto::{
    CertMutationResponse, CertSummaryDto, CreateJoinTokenRequest, CreateJoinTokenResponse,
    CreateTokenRequest, CreateTokenResponse, DeleteRevisionResponse, DnsRecordUpsertRequest,
    DnsZoneUpsertRequest, EnableDnssecResponse, GeoOverrideUpsertRequest, GslbPoolUpsertRequest,
    HealthResponse, MetricsSummaryResponse, OriginMtlsInput, PrefetchApiRequest,
    PrefetchApiResponse, PurgeApiRequest, PurgeApiResponse, RenewNodeCertResponse, SiteResponse,
    SiteUpsertRequest, UploadCertRequest, UpsertRevisionResponse, UpsertTenantRequest,
    UpstreamPoolResponse, UpstreamPoolUpsertRequest, UrlAuthInput, WafAuditEventDto,
    WafProfileUpsertRequest, ZoneDnssecDsResponse,
};
use nozdormu_ctrl_api::{ApiTlsIdentity, CtrlApiConfig, CtrlApiServer, CtrlApiServerHandle};
use nozdormu_ctrl_hub::{WatchHub, WatchHubConfig};
use nozdormu_ctrl_pki::{ClusterCa, ClusterCaConfig};
use nozdormu_ctrl_store::{
    ALG_ML_KEM_1024_HKDF_SHA384_AES_256_GCM, CtrlStore, EnvelopeCipher, RedbCtrlStore,
    bytes_to_hex, now_unix_ms, random_bytes, sha256_bytes,
};
use nozdormu_proto::{
    ApiTokenDto, ApiTokenRole, CachePolicyConfig, CertId, CompressionConfig, DnsRecordConfig,
    DnsRecordData, DnsRecordId, DnsZoneConfig, DnsZoneId, GeoOverrideRule, GslbEndpoint,
    GslbHealthSnapshot, GslbPoolConfig, GslbPoolId, HealthCheckConfig, IpAclConfig, LbPolicy,
    NodeId, NodeStatusDto, PurgeKind, PurgeMode, Revision, SecretText, SiteId, SiteMetricsSummary,
    SiteWafBinding, TenantConfig, TenantId, UpstreamEndpoint, UpstreamPoolId, UrlAuthMode,
    WafProfileConfig, WafProfileId,
};
use rcgen::{CertificateParams, KeyPair, PKCS_ECDSA_P256_SHA256};
use reqwest::StatusCode;
use rustls::ClientConfig;
use rustls::crypto::aws_lc_rs;
use rustls::pki_types::CertificateDer;
use rustls::pki_types::pem::PemObject as _;
use tempfile::TempDir;

#[path = "api/certificates.rs"]
mod certificates;

struct TestHarness {
    _dir: TempDir,
    store: Arc<RedbCtrlStore>,
    hub: WatchHub,
    handle: CtrlApiServerHandle,
    base_url: String,
    admin_token: String,
    client: reqwest::Client,
}

fn plaintext_client() -> reqwest::Client {
    let tls = ClientConfig::builder_with_provider(Arc::new(aws_lc_rs::default_provider()))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(rustls::RootCertStore::empty())
        .with_no_client_auth();
    reqwest::Client::builder()
        .no_proxy()
        .tls_backend_preconfigured(tls)
        .timeout(Duration::from_secs(10))
        .build()
        .unwrap()
}

fn tls_client(ca_pem: &str) -> reqwest::Client {
    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(ca_pem.as_bytes())
        .collect::<Result<Vec<_>, _>>()
        .unwrap();
    let mut roots = rustls::RootCertStore::empty();
    for c in certs {
        roots.add(c).unwrap();
    }
    let tls = ClientConfig::builder_with_provider(Arc::new(aws_lc_rs::default_provider()))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    reqwest::Client::builder()
        .no_proxy()
        .tls_backend_preconfigured(tls)
        .timeout(Duration::from_secs(10))
        .build()
        .unwrap()
}

async fn setup_server(tls: Option<(ApiTlsIdentity, String)>) -> TestHarness {
    let dir = tempfile::tempdir().unwrap();
    let store = Arc::new(
        RedbCtrlStore::open(dir.path().join("ctrl.redb"))
            .await
            .unwrap(),
    );
    let cipher = Arc::new(EnvelopeCipher::generate_random(1).unwrap());
    let cluster_ca = Arc::new(
        ClusterCa::load_or_init(store.clone(), cipher.clone(), ClusterCaConfig::default())
            .await
            .unwrap(),
    );

    let admin_token = format!("noz_admin_{}", bytes_to_hex(&random_bytes::<16>().unwrap()));
    let admin_dto = ApiTokenDto {
        id: "tok_admin".to_owned(),
        name: "root-admin".to_owned(),
        role: ApiTokenRole::Admin,
        tenant_id: None,
        created_at_ms: now_unix_ms(),
        expires_at_ms: None,
    };
    assert!(
        store
            .ensure_bootstrap_admin_token(
                admin_dto,
                sha256_bytes(admin_token.as_bytes()),
                now_unix_ms(),
            )
            .await
            .unwrap()
    );

    let hub = WatchHub::new(store.clone(), cipher, cluster_ca, WatchHubConfig::default());
    let acme = Arc::new(
        AcmeManager::with_reqwest_transport(hub.clone(), AcmeManagerConfig::default()).unwrap(),
    );

    let listen = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
    let (cfg, client, scheme) = match tls {
        Some((identity, ca_pem)) => (
            CtrlApiConfig::tls(listen, identity),
            tls_client(&ca_pem),
            "https",
        ),
        None => (CtrlApiConfig::plaintext(listen), plaintext_client(), "http"),
    };

    let server = CtrlApiServer::new(hub.clone(), acme, cfg);
    let handle = server.serve().await.unwrap();
    let base_url = format!("{scheme}://127.0.0.1:{}", handle.listen_addr().port());

    TestHarness {
        _dir: dir,
        store,
        hub,
        handle,
        base_url,
        admin_token,
        client,
    }
}

fn generate_self_signed_leaf(cn_or_san: &str) -> (String, String) {
    let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
    let params = CertificateParams::new(vec![cn_or_san.to_owned()]).unwrap();
    let cert = params.self_signed(&key).unwrap();
    (cert.pem(), key.serialize_pem())
}

#[tokio::test]
async fn rbac_multi_tenant_isolation_and_read_only_enforcement() {
    let h = setup_server(None).await;

    // 1. /healthz works without auth
    let health = h
        .client
        .get(format!("{}/healthz", h.base_url))
        .send()
        .await
        .unwrap();
    assert_eq!(health.status(), StatusCode::OK);
    let health_body: HealthResponse = health.json().await.unwrap();
    assert_eq!(health_body.status, "ok");

    // 2. Protected route without Bearer token returns 401
    let unauth = h
        .client
        .get(format!("{}/api/v1/sites", h.base_url))
        .send()
        .await
        .unwrap();
    assert_eq!(unauth.status(), StatusCode::UNAUTHORIZED);

    // 3. Admin creates two tenants t1 and t2
    for (id, name) in [("t1", "Tenant One"), ("t2", "Tenant Two")] {
        let resp = h
            .client
            .post(format!("{}/api/v1/tenants", h.base_url))
            .bearer_auth(&h.admin_token)
            .json(&UpsertTenantRequest {
                certificates: None,
                id: TenantId::new(id),
                name: name.to_owned(),
                enabled: true,
            })
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
    }

    // 4. Admin creates TenantOperator(t1), TenantOperator(t2), and ReadOnly(t1)
    let op_t1: CreateTokenResponse = h
        .client
        .post(format!("{}/api/v1/tokens", h.base_url))
        .bearer_auth(&h.admin_token)
        .json(&CreateTokenRequest {
            name: "op-t1".to_owned(),
            role: ApiTokenRole::TenantOperator,
            tenant_id: Some(TenantId::new("t1")),
            ttl_secs: Some(3600),
        })
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();

    let op_t2: CreateTokenResponse = h
        .client
        .post(format!("{}/api/v1/tokens", h.base_url))
        .bearer_auth(&h.admin_token)
        .json(&CreateTokenRequest {
            name: "op-t2".to_owned(),
            role: ApiTokenRole::TenantOperator,
            tenant_id: Some(TenantId::new("t2")),
            ttl_secs: Some(3600),
        })
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();

    let ro_t1: CreateTokenResponse = h
        .client
        .post(format!("{}/api/v1/tokens", h.base_url))
        .bearer_auth(&h.admin_token)
        .json(&CreateTokenRequest {
            name: "ro-t1".to_owned(),
            role: ApiTokenRole::ReadOnly,
            tenant_id: Some(TenantId::new("t1")),
            ttl_secs: Some(3600),
        })
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();

    // 5. TenantOperator(t1) cannot hit Admin-only endpoints
    for (method, path) in [
        ("GET", "/api/v1/tenants"),
        ("GET", "/api/v1/tokens"),
        ("GET", "/api/v1/nodes"),
    ] {
        let resp = h
            .client
            .request(method.parse().unwrap(), format!("{}{path}", h.base_url))
            .bearer_auth(op_t1.raw_token.expose_secret())
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::FORBIDDEN, "path {path}");
    }

    // 6. TenantOperator(t1) creates upstream + site + waf-profile + cert in t1
    let up_t1 = UpstreamPoolUpsertRequest {
        id: UpstreamPoolId::new("pool-t1"),
        tenant_id: None, // defaults to t1
        endpoints: vec![UpstreamEndpoint {
            addr: "127.0.0.1:9001".to_owned(),
            weight: 1,
            tls: false,
        }],
        lb_policy: LbPolicy::P2cEwma,
        health_check: HealthCheckConfig::default(),
        origin_sni: None,
        origin_mtls: None,
        pqc_strict: false,
    };
    assert_eq!(
        h.client
            .post(format!("{}/api/v1/upstreams", h.base_url))
            .bearer_auth(op_t1.raw_token.expose_secret())
            .json(&up_t1)
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );

    let site_t1 = SiteUpsertRequest {
        automatic_https: None,
        id: SiteId::new("site-t1"),
        tenant_id: Some(TenantId::new("t1")),
        hosts: vec!["t1.example.com".to_owned()],
        upstream_pool: UpstreamPoolId::new("pool-t1"),
        origin_shield: None,
        cache_policy: CachePolicyConfig::default(),
        rules: vec![],
        acl: IpAclConfig::default(),
        rate_limit: None,
        url_auth: None,
        compression: CompressionConfig::default(),
        waf: SiteWafBinding::default(),
        h3_alt_svc: false,
    };
    assert_eq!(
        h.client
            .post(format!("{}/api/v1/sites", h.base_url))
            .bearer_auth(op_t1.raw_token.expose_secret())
            .json(&site_t1)
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );

    // TenantOperator(t2) creates site-t2
    let site_t2 = SiteUpsertRequest {
        automatic_https: None,
        id: SiteId::new("site-t2"),
        tenant_id: Some(TenantId::new("t2")),
        hosts: vec!["t2.example.com".to_owned()],
        upstream_pool: UpstreamPoolId::new("pool-t2"),
        origin_shield: None,
        cache_policy: CachePolicyConfig::default(),
        rules: vec![],
        acl: IpAclConfig::default(),
        rate_limit: None,
        url_auth: None,
        compression: CompressionConfig::default(),
        waf: SiteWafBinding::default(),
        h3_alt_svc: false,
    };
    assert_eq!(
        h.client
            .post(format!("{}/api/v1/sites", h.base_url))
            .bearer_auth(op_t2.raw_token.expose_secret())
            .json(&site_t2)
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );

    // 7. Cross-tenant 403 checks
    assert_eq!(
        h.client
            .get(format!("{}/api/v1/sites/site-t2", h.base_url))
            .bearer_auth(op_t1.raw_token.expose_secret())
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        h.client
            .get(format!("{}/api/v1/sites?tenant_id=t2", h.base_url))
            .bearer_auth(op_t1.raw_token.expose_secret())
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        h.client
            .delete(format!("{}/api/v1/sites/site-t2", h.base_url))
            .bearer_auth(op_t1.raw_token.expose_secret())
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::FORBIDDEN
    );
    // TenantOperator(t1) cannot overwrite site-t2 by reusing its id
    let mut hijack = site_t2.clone();
    hijack.tenant_id = Some(TenantId::new("t1"));
    assert_eq!(
        h.client
            .post(format!("{}/api/v1/sites", h.base_url))
            .bearer_auth(op_t1.raw_token.expose_secret())
            .json(&hijack)
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::FORBIDDEN
    );
    // Cross-tenant purge & prefetch 403
    assert_eq!(
        h.client
            .post(format!("{}/api/v1/purge", h.base_url))
            .bearer_auth(op_t1.raw_token.expose_secret())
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
    assert_eq!(
        h.client
            .post(format!("{}/api/v1/prefetch", h.base_url))
            .bearer_auth(op_t1.raw_token.expose_secret())
            .json(&PrefetchApiRequest {
                site_id: SiteId::new("site-t2"),
                urls: vec!["https://t2.example.com/a".to_owned()],
            })
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::FORBIDDEN
    );

    // 8. ReadOnly(t1) can GET t1 sites, cannot GET t2 sites, cannot POST/DELETE
    let ro_list: Vec<SiteResponse> = h
        .client
        .get(format!("{}/api/v1/sites", h.base_url))
        .bearer_auth(ro_t1.raw_token.expose_secret())
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(ro_list.len(), 1);
    assert_eq!(ro_list[0].id.as_str(), "site-t1");

    assert_eq!(
        h.client
            .get(format!("{}/api/v1/sites/site-t2", h.base_url))
            .bearer_auth(ro_t1.raw_token.expose_secret())
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        h.client
            .post(format!("{}/api/v1/sites", h.base_url))
            .bearer_auth(ro_t1.raw_token.expose_secret())
            .json(&site_t1)
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        h.client
            .delete(format!("{}/api/v1/sites/site-t1", h.base_url))
            .bearer_auth(ro_t1.raw_token.expose_secret())
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        h.client
            .post(format!("{}/api/v1/purge", h.base_url))
            .bearer_auth(ro_t1.raw_token.expose_secret())
            .json(&PurgeApiRequest {
                site_id: SiteId::new("site-t1"),
                kind: PurgeKind::EntireSite,
                mode: PurgeMode::Delete,
            })
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::FORBIDDEN
    );

    h.handle.shutdown().await;
}

#[tokio::test]
async fn full_crud_purge_prefetch_nodes_telemetry_and_tls() {
    let (server_cert_pem, server_key_pem) = generate_self_signed_leaf("127.0.0.1");
    let identity =
        ApiTlsIdentity::from_pem(server_cert_pem.clone(), SecretText::new(server_key_pem));
    let h = setup_server(Some((identity, server_cert_pem))).await;
    assert!(h.handle.is_tls());

    // Tenant CRUD
    let tenant: TenantConfig = h
        .client
        .post(format!("{}/api/v1/tenants", h.base_url))
        .bearer_auth(&h.admin_token)
        .json(&UpsertTenantRequest {
            certificates: None,
            id: TenantId::new("acme"),
            name: "Acme Corp".to_owned(),
            enabled: true,
        })
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(tenant.id.as_str(), "acme");

    let tenants: Vec<TenantConfig> = h
        .client
        .get(format!("{}/api/v1/tenants", h.base_url))
        .bearer_auth(&h.admin_token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(tenants.len(), 1);

    // Upstream with origin mTLS (private key sealed at rest, omitted from response)
    let client = nozdormu_test_pki::issuer()
        .issue(
            &zilliax::Identity::client("edge-client").unwrap(),
            time::OffsetDateTime::now_utc(),
        )
        .unwrap();
    let up_resp: UpsertRevisionResponse<UpstreamPoolResponse> = h
        .client
        .post(format!("{}/api/v1/upstreams", h.base_url))
        .bearer_auth(&h.admin_token)
        .json(&UpstreamPoolUpsertRequest {
            id: UpstreamPoolId::new("origin-acme"),
            tenant_id: Some(TenantId::new("acme")),
            endpoints: vec![UpstreamEndpoint {
                addr: "10.0.0.10:443".to_owned(),
                weight: 10,
                tls: true,
            }],
            lb_policy: LbPolicy::KetamaHash,
            health_check: HealthCheckConfig::default(),
            origin_sni: Some("origin.acme.test".to_owned()),
            origin_mtls: Some(OriginMtlsInput::External {
                client_cert_pem: client.chain.pem().to_owned(),
                client_key_pem: SecretText::new(client.key_pem()),
                ca_pem: None,
            }),
            pqc_strict: false,
        })
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(up_resp.revision, Revision::new(1));
    assert!(up_resp.item.origin_mtls.as_ref().unwrap().has_client_key);

    // WAF profile CRUD
    let waf_resp: UpsertRevisionResponse<WafProfileConfig> = h
        .client
        .post(format!("{}/api/v1/waf-profiles", h.base_url))
        .bearer_auth(&h.admin_token)
        .json(&WafProfileUpsertRequest {
            id: WafProfileId::new("waf-acme"),
            tenant_id: Some(TenantId::new("acme")),
            content_sha256: None,
            directives_bundle: vec![("/main.conf".to_owned(), b"SecRuleEngine On\n".to_vec())],
        })
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(waf_resp.revision, Revision::new(2));

    // Site with url_auth secret
    let site_resp: UpsertRevisionResponse<SiteResponse> = h
        .client
        .post(format!("{}/api/v1/sites", h.base_url))
        .bearer_auth(&h.admin_token)
        .json(&SiteUpsertRequest {
            automatic_https: None,
            id: SiteId::new("site-acme"),
            tenant_id: Some(TenantId::new("acme")),
            hosts: vec!["cdn.acme.test".to_owned()],
            upstream_pool: UpstreamPoolId::new("origin-acme"),
            origin_shield: None,
            cache_policy: CachePolicyConfig::default(),
            rules: vec![],
            acl: IpAclConfig::default(),
            rate_limit: None,
            url_auth: Some(UrlAuthInput {
                secret_id: "k1".to_owned(),
                secret: SecretText::new("super-secret-hmac-key"),
                ttl_secs: 600,
                param_name: "sig".to_owned(),
                sign_mode: UrlAuthMode::HmacSha256Hex,
            }),
            compression: CompressionConfig::default(),
            waf: SiteWafBinding {
                profile_id: Some(WafProfileId::new("waf-acme")),
                ..SiteWafBinding::default()
            },
            h3_alt_svc: true,
        })
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(site_resp.revision, Revision::new(3));
    assert!(site_resp.item.url_auth.as_ref().unwrap().has_secret);

    // Custom Cert upload + list + delete
    let (leaf_pem, leaf_key_pem) = generate_self_signed_leaf("cdn.acme.test");
    let cert_resp: CertMutationResponse = h
        .client
        .post(format!("{}/api/v1/certs/upload", h.base_url))
        .bearer_auth(&h.admin_token)
        .json(&UploadCertRequest {
            tenant_id: Some(TenantId::new("acme")),
            cert_id: Some(CertId::new("cert-acme")),
            subjects: vec![],
            chain_pem: leaf_pem,
            key_pem: SecretText::new(leaf_key_pem),
        })
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(cert_resp.revision, Revision::new(4));
    assert_eq!(cert_resp.certificate.subjects, vec!["cdn.acme.test"]);

    let certs: Vec<CertSummaryDto> = h
        .client
        .get(format!("{}/api/v1/certs?tenant_id=acme", h.base_url))
        .bearer_auth(&h.admin_token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(certs.len(), 1);

    // Purge & Prefetch bump revision
    let purge_resp: PurgeApiResponse = h
        .client
        .post(format!("{}/api/v1/purge", h.base_url))
        .bearer_auth(&h.admin_token)
        .json(&PurgeApiRequest {
            site_id: SiteId::new("site-acme"),
            kind: PurgeKind::Prefix("/static/".to_owned()),
            mode: PurgeMode::Expire,
        })
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(purge_resp.revision, Revision::new(5));

    let prefetch_resp: PrefetchApiResponse = h
        .client
        .post(format!("{}/api/v1/prefetch", h.base_url))
        .bearer_auth(&h.admin_token)
        .json(&PrefetchApiRequest {
            site_id: SiteId::new("site-acme"),
            urls: vec!["https://cdn.acme.test/app.js".to_owned()],
        })
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(prefetch_resp.revision, Revision::new(6));

    // Join token -> enroll via WatchHub -> list nodes -> renew-cert
    let jt: CreateJoinTokenResponse = h
        .client
        .post(format!("{}/api/v1/nodes/join-tokens", h.base_url))
        .bearer_auth(&h.admin_token)
        .json(&CreateJoinTokenRequest {
            role: nozdormu_proto::NodeRole::Edge,
            node_id: Some(NodeId::new("edge-nyc-1")),
            ttl_secs: Some(600),
        })
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(jt.info.node_id, Some(NodeId::new("edge-nyc-1")));

    let (request, _) = support::prepare(
        &h.hub.cluster_ca(),
        &NodeId::new("edge-nyc-1"),
        nozdormu_proto::NodeRole::Edge,
        jt.join_token.expose_secret(),
    );
    h.hub.handle_enroll(request).await.unwrap();
    let nodes: Vec<NodeStatusDto> = h
        .client
        .get(format!("{}/api/v1/nodes", h.base_url))
        .bearer_auth(&h.admin_token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(nodes.len(), 1);
    assert_eq!(nodes[0].node_id.as_str(), "edge-nyc-1");

    let renewed: RenewNodeCertResponse = h
        .client
        .post(format!("{}/api/v1/nodes/edge-nyc-1/renew-cert", h.base_url))
        .bearer_auth(&h.admin_token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(renewed.node_id.as_str(), "edge-nyc-1");
    assert!(renewed.renewal_requested);
    let fingerprint = nodes[0].certificate_fingerprint.as_deref().unwrap();
    let revoke = |fp: &str| {
        h.client
            .delete(format!("{}/api/v1/nodes/edge-nyc-1/certs/{fp}", h.base_url))
            .bearer_auth(&h.admin_token)
    };
    assert_eq!(
        revoke("obsolete").send().await.unwrap().status(),
        http::StatusCode::CONFLICT
    );
    let revoked: NodeStatusDto = revoke(fingerprint)
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(revoked.certificate_revoked && !revoked.renewal_requested);

    // Verify metrics/summary & audit/waf tenant filtering via WatchHub state
    // (Smoke-check empty query returns 200 JSON)
    let metrics: MetricsSummaryResponse = h
        .client
        .get(format!("{}/api/v1/metrics/summary", h.base_url))
        .bearer_auth(&h.admin_token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(metrics.sites.len(), 0);

    let audit: Vec<WafAuditEventDto> = h
        .client
        .get(format!("{}/api/v1/audit/waf?limit=10", h.base_url))
        .bearer_auth(&h.admin_token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(audit.len(), 0);

    // Delete resources and confirm revision advances
    assert_eq!(
        h.client
            .delete(format!("{}/api/v1/certs/cert-acme", h.base_url))
            .bearer_auth(&h.admin_token)
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );
    assert_eq!(
        h.client
            .delete(format!("{}/api/v1/sites/site-acme", h.base_url))
            .bearer_auth(&h.admin_token)
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );
    assert_eq!(
        h.client
            .delete(format!("{}/api/v1/waf-profiles/waf-acme", h.base_url))
            .bearer_auth(&h.admin_token)
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );
    assert_eq!(
        h.client
            .delete(format!("{}/api/v1/upstreams/origin-acme", h.base_url))
            .bearer_auth(&h.admin_token)
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );
    assert_eq!(h.store.current_revision().await.unwrap(), Revision::new(10));

    let _unused: HashMap<String, SiteMetricsSummary> = HashMap::new();
    h.handle.shutdown().await;
}

struct ChannelBody {
    rx: tokio::sync::mpsc::Receiver<bytes::Bytes>,
}

impl hyper::body::Body for ChannelBody {
    type Data = bytes::Bytes;
    type Error = std::convert::Infallible;

    fn poll_frame(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Result<hyper::body::Frame<Self::Data>, Self::Error>>> {
        match self.rx.poll_recv(cx) {
            std::task::Poll::Ready(Some(b)) => {
                std::task::Poll::Ready(Some(Ok(hyper::body::Frame::data(b))))
            }
            std::task::Poll::Ready(None) => std::task::Poll::Ready(None),
            std::task::Poll::Pending => std::task::Poll::Pending,
        }
    }
}

#[tokio::test]
async fn api_mutations_push_watchhub_deltas_and_scope_telemetry_by_tenant() {
    use bytes::BytesMut;
    use http_body_util::BodyExt as _;
    use hyper_util::rt::{TokioExecutor, TokioIo};
    use nozdormu_ctrl_hub::{HubServer, HubServerConfig};
    use nozdormu_proto::{
        CtrlToEdgeFrame, DEFAULT_MAX_FRAME_BYTES, EdgeConfigDeltaOp, EdgeToCtrlFrame, encode_frame,
        try_decode_frame,
    };
    use rustls::pki_types::{PrivateKeyDer, ServerName};
    use tokio::net::TcpStream;
    use tokio_rustls::TlsConnector;

    let h = setup_server(None).await;

    // Start HubServer sharing the same WatchHub
    let hub_tls = h
        .hub
        .cluster_ca()
        .service(
            nozdormu_ctrl_pki::Service::WatchHub,
            ["localhost", "127.0.0.1"],
        )
        .await
        .unwrap();
    let hub_handle = HubServer::new(
        h.hub.clone(),
        HubServerConfig {
            enroll_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
            mtls_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
            http01_addr: None,
            tls_identity: hub_tls.clone(),
            mtls_tls_identity: None,
            provider: None,
        },
    )
    .serve()
    .await
    .unwrap();

    // Create tenants, tokens, and sites
    for id in ["t1", "t2"] {
        assert_eq!(
            h.client
                .post(format!("{}/api/v1/tenants", h.base_url))
                .bearer_auth(&h.admin_token)
                .json(&UpsertTenantRequest {
                    certificates: None,
                    id: TenantId::new(id),
                    name: format!("Tenant {id}"),
                    enabled: true,
                })
                .send()
                .await
                .unwrap()
                .status(),
            StatusCode::OK
        );
        assert_eq!(
            h.client
                .post(format!("{}/api/v1/sites", h.base_url))
                .bearer_auth(&h.admin_token)
                .json(&SiteUpsertRequest {
                    automatic_https: None,
                    id: SiteId::new(format!("site-{id}")),
                    tenant_id: Some(TenantId::new(id)),
                    hosts: vec![format!("{id}.example.com")],
                    upstream_pool: UpstreamPoolId::new(format!("pool-{id}")),
                    origin_shield: None,
                    cache_policy: CachePolicyConfig::default(),
                    rules: vec![],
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
    }

    let ro_t1: CreateTokenResponse = h
        .client
        .post(format!("{}/api/v1/tokens", h.base_url))
        .bearer_auth(&h.admin_token)
        .json(&CreateTokenRequest {
            name: "ro-t1".to_owned(),
            role: ApiTokenRole::ReadOnly,
            tenant_id: Some(TenantId::new("t1")),
            ttl_secs: Some(3600),
        })
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();

    // Issue join token via API and enroll edge-stream-1
    let jt: CreateJoinTokenResponse = h
        .client
        .post(format!("{}/api/v1/nodes/join-tokens", h.base_url))
        .bearer_auth(&h.admin_token)
        .json(&CreateJoinTokenRequest {
            role: nozdormu_proto::NodeRole::Edge,
            node_id: Some(NodeId::new("edge-stream-1")),
            ttl_secs: Some(600),
        })
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let (request, enrolled_key) = support::prepare(
        &h.hub.cluster_ca(),
        &NodeId::new("edge-stream-1"),
        nozdormu_proto::NodeRole::Edge,
        jt.join_token.expose_secret(),
    );
    let enrolled = h.hub.handle_enroll(request).await.unwrap();
    let roots = h.hub.cluster_ca().root_cert_store().unwrap();
    let client_certs: Vec<CertificateDer<'static>> =
        CertificateDer::pem_slice_iter(enrolled.node_cert_pem.as_bytes())
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
    let client_key = PrivateKeyDer::from_pem_slice(enrolled_key.as_bytes()).unwrap();
    let mut tls_cfg = ClientConfig::builder_with_provider(Arc::new(aws_lc_rs::default_provider()))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_client_auth_cert(client_certs, client_key)
        .unwrap();
    tls_cfg.alpn_protocols = vec![b"h2".to_vec()];

    let tcp = TcpStream::connect(hub_handle.mtls_addr()).await.unwrap();
    let tls_stream = TlsConnector::from(Arc::new(tls_cfg))
        .connect(ServerName::try_from("127.0.0.1").unwrap(), tcp)
        .await
        .unwrap();
    let (mut sender, conn) = hyper::client::conn::http2::Builder::new(TokioExecutor::new())
        .handshake(TokioIo::new(tls_stream))
        .await
        .unwrap();
    tokio::spawn(async move {
        let _ = conn.await;
    });

    let (edge_tx, edge_rx) = tokio::sync::mpsc::channel::<bytes::Bytes>(16);
    let req = http::Request::builder()
        .method(http::Method::POST)
        .uri("https://127.0.0.1/hub/v1/stream")
        .header(
            http::header::CONTENT_TYPE,
            nozdormu_proto::framing::WATCH_CONTENT_TYPE,
        )
        .body(ChannelBody { rx: edge_rx })
        .unwrap();
    let resp = sender.send_request(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let mut resp_body = resp.into_body();

    // Send Hello and read initial FullSnapshot
    let hello = encode_frame(&EdgeToCtrlFrame::Hello {
        node_id: NodeId::new("edge-stream-1"),
        last_seen_rev: Revision::ZERO,
        capabilities: vec!["waf".to_owned()],
    })
    .unwrap();
    edge_tx.send(bytes::Bytes::from(hello)).await.unwrap();

    let mut read_buf = BytesMut::new();
    let first_frame = loop {
        if let Some(f) =
            try_decode_frame::<CtrlToEdgeFrame>(&mut read_buf, DEFAULT_MAX_FRAME_BYTES).unwrap()
        {
            break f;
        }
        let chunk = resp_body
            .frame()
            .await
            .unwrap()
            .unwrap()
            .into_data()
            .unwrap();
        read_buf.extend_from_slice(&chunk);
    };
    assert!(matches!(first_frame, CtrlToEdgeFrame::FullSnapshot(_)));

    // Trigger a Purge via REST API and verify WatchHub pushes DeltaBatch immediately
    let purge_resp: PurgeApiResponse = h
        .client
        .post(format!("{}/api/v1/purge", h.base_url))
        .bearer_auth(&h.admin_token)
        .json(&PurgeApiRequest {
            site_id: SiteId::new("site-t1"),
            kind: PurgeKind::ExactUrl("https://t1.example.com/index.html".to_owned()),
            mode: PurgeMode::Delete,
        })
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(purge_resp.revision, Revision::new(3));

    let delta_frame = tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            if let Some(f) =
                try_decode_frame::<CtrlToEdgeFrame>(&mut read_buf, DEFAULT_MAX_FRAME_BYTES).unwrap()
            {
                break f;
            }
            let chunk = resp_body
                .frame()
                .await
                .unwrap()
                .unwrap()
                .into_data()
                .unwrap();
            read_buf.extend_from_slice(&chunk);
        }
    })
    .await
    .unwrap();
    match delta_frame {
        CtrlToEdgeFrame::DeltaBatch { events, .. } => {
            assert!(
                events
                    .iter()
                    .any(|e| matches!(e.op, EdgeConfigDeltaOp::Purge(_)))
            );
        }
        other => panic!("expected DeltaBatch, got {other:?}"),
    }

    // Edge sends MetricsAggregate and WafAuditBatch for both t1 and t2
    let metrics_frame = encode_frame(&EdgeToCtrlFrame::MetricsAggregate {
        node_id: NodeId::new("edge-stream-1"),
        window_secs: 10,
        sites: vec![
            SiteMetricsSummary {
                site_id: SiteId::new("site-t1"),
                requests_total: 100,
                cache_hits: 80,
                ..SiteMetricsSummary::default()
            },
            SiteMetricsSummary {
                site_id: SiteId::new("site-t2"),
                requests_total: 250,
                cache_hits: 200,
                ..SiteMetricsSummary::default()
            },
        ],
    })
    .unwrap();
    edge_tx
        .send(bytes::Bytes::from(metrics_frame))
        .await
        .unwrap();

    let audit_frame = encode_frame(&EdgeToCtrlFrame::WafAuditBatch {
        node_id: NodeId::new("edge-stream-1"),
        ocsf_events: vec![
            br#"{"class_uid":4002,"http_request":{"url":{"hostname":"t1.example.com"}},"rule_id":1001}"#.to_vec(),
            br#"{"class_uid":4002,"http_request":{"url":{"hostname":"t2.example.com"}},"rule_id":2002}"#.to_vec(),
        ],
    })
    .unwrap();
    edge_tx.send(bytes::Bytes::from(audit_frame)).await.unwrap();

    // Poll briefly until hub ingests telemetry
    for _ in 0..20 {
        if !h.hub.aggregated_site_metrics(None).await.is_empty()
            && !h.hub.recent_waf_audit_events(None, 10).await.is_empty()
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }

    // Admin sees both sites in metrics and both WAF events
    let admin_metrics: MetricsSummaryResponse = h
        .client
        .get(format!("{}/api/v1/metrics/summary", h.base_url))
        .bearer_auth(&h.admin_token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(admin_metrics.sites.len(), 2);

    let admin_waf: Vec<WafAuditEventDto> = h
        .client
        .get(format!("{}/api/v1/audit/waf", h.base_url))
        .bearer_auth(&h.admin_token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(admin_waf.len(), 2);

    // ReadOnly(t1) sees ONLY t1 metrics & t1 WAF audit events, and gets 403 on site-t2
    let t1_metrics: MetricsSummaryResponse = h
        .client
        .get(format!("{}/api/v1/metrics/summary", h.base_url))
        .bearer_auth(ro_t1.raw_token.expose_secret())
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(t1_metrics.sites.len(), 1);
    assert_eq!(t1_metrics.sites[0].site_id.as_str(), "site-t1");

    let t1_waf: Vec<WafAuditEventDto> = h
        .client
        .get(format!("{}/api/v1/audit/waf", h.base_url))
        .bearer_auth(ro_t1.raw_token.expose_secret())
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(t1_waf.len(), 1);
    assert_eq!(t1_waf[0].event["rule_id"], 1001);

    assert_eq!(
        h.client
            .get(format!(
                "{}/api/v1/metrics/summary?site_id=site-t2",
                h.base_url
            ))
            .bearer_auth(ro_t1.raw_token.expose_secret())
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        h.client
            .get(format!("{}/api/v1/audit/waf?site_id=site-t2", h.base_url))
            .bearer_auth(ro_t1.raw_token.expose_secret())
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::FORBIDDEN
    );

    // Create a second site under tenant t1 (site-t1-b) and send OCSF events carrying
    // `"tenant_id": "t1"` alongside `"site_id"` or hostname, then verify `?site_id=site-t1`
    // filters out `site-t1-b` events of the same tenant.
    assert_eq!(
        h.client
            .post(format!("{}/api/v1/sites", h.base_url))
            .bearer_auth(&h.admin_token)
            .json(&SiteUpsertRequest {
                automatic_https: None,
                id: SiteId::new("site-t1-b"),
                tenant_id: Some(TenantId::new("t1")),
                hosts: vec!["t1b.example.com".to_owned()],
                upstream_pool: UpstreamPoolId::new("pool-t1"),
                origin_shield: None,
                cache_policy: CachePolicyConfig::default(),
                rules: vec![],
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

    let same_tenant_batch = encode_frame(&EdgeToCtrlFrame::WafAuditBatch {
        node_id: NodeId::new("edge-stream-1"),
        ocsf_events: vec![
            br#"{"class_uid":4002,"tenant_id":"t1","site_id":"site-t1","rule_id":1002}"#.to_vec(),
            br#"{"class_uid":4002,"tenant_id":"t1","site_id":"site-t1-b","rule_id":1003}"#.to_vec(),
            br#"{"class_uid":4002,"tenant_id":"t1","http_request":{"url":{"hostname":"t1b.example.com"}},"rule_id":1004}"#.to_vec(),
        ],
    })
    .unwrap();
    edge_tx
        .send(bytes::Bytes::from(same_tenant_batch))
        .await
        .unwrap();

    for _ in 0..20 {
        if h.hub.recent_waf_audit_events(None, 10).await.len() >= 5 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }

    // Tenant-wide query for ReadOnly(t1) returns all 4 t1 events (rules 1001, 1002, 1003, 1004).
    let t1_all_waf: Vec<WafAuditEventDto> = h
        .client
        .get(format!("{}/api/v1/audit/waf", h.base_url))
        .bearer_auth(ro_t1.raw_token.expose_secret())
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(t1_all_waf.len(), 4);

    // Site-filtered query `?site_id=site-t1` for ReadOnly(t1) must exclude site-t1-b (1003, 1004).
    let site_a_waf: Vec<WafAuditEventDto> = h
        .client
        .get(format!("{}/api/v1/audit/waf?site_id=site-t1", h.base_url))
        .bearer_auth(ro_t1.raw_token.expose_secret())
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let rule_ids: Vec<i64> = site_a_waf
        .iter()
        .filter_map(|e| e.event["rule_id"].as_i64())
        .collect();
    assert_eq!(rule_ids, vec![1002, 1001]);

    // Same site-filtered check for Admin caller.
    let admin_site_a_waf: Vec<WafAuditEventDto> = h
        .client
        .get(format!("{}/api/v1/audit/waf?site_id=site-t1", h.base_url))
        .bearer_auth(&h.admin_token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let admin_rule_ids: Vec<i64> = admin_site_a_waf
        .iter()
        .filter_map(|e| e.event["rule_id"].as_i64())
        .collect();
    assert_eq!(admin_rule_ids, vec![1002, 1001]);

    drop(edge_tx);
    hub_handle.shutdown().await;
    h.handle.shutdown().await;
}

#[tokio::test]
async fn api_pqc_cert_algorithms_upstream_pqc_strict_and_tls_pqc_strict() {
    use nozdormu_ctrl_acme::{AcmeError, IssuedCertRecord, KeyAlgorithm};
    use nozdormu_ctrl_api::dto::{CertMutationResponse, IssueCertRequest};
    use nozdormu_ctrl_api::{AcmeOps, ApiFuture};
    use nozdormu_ctrl_store::SecretAad;
    use nozdormu_proto::tls::{CLASSICAL_KX_GROUPS, pqc_strict_provider};
    use nozdormu_proto::{CertSource, CertificateBundleDto};
    use rcgen::PKCS_ML_DSA_65;
    use tokio::sync::Mutex;
    use url::Url;

    struct RecordingAcmeOps {
        hub: WatchHub,
        calls: Mutex<Vec<(Option<KeyAlgorithm>, Option<KeyAlgorithm>)>>,
    }

    impl AcmeOps for RecordingAcmeOps {
        fn issue(
            &self,
            order: nozdormu_ctrl_acme::CertificateOrder,
        ) -> ApiFuture<'_, IssuedCertRecord> {
            let nozdormu_ctrl_acme::CertificateOrder {
                tenant_id,
                cert_id,
                subjects: subject_strs,
                key_algorithm,
                account_key_algorithm,
                ..
            } = order;
            Box::pin(async move {
                self.calls
                    .lock()
                    .await
                    .push((key_algorithm, account_key_algorithm));
                let kp = KeyPair::generate_for(&PKCS_ML_DSA_65).unwrap();
                let cert = CertificateParams::new(subject_strs.clone())
                    .unwrap()
                    .self_signed(&kp)
                    .unwrap();
                let cid = cert_id.unwrap_or_else(|| CertId::new("issued-pqc-1"));
                let aad = SecretAad::certificate_key(tenant_id.as_str(), cid.as_str());
                let encrypted_key = self
                    .hub
                    .cipher()
                    .seal_text(aad, &SecretText::new(kp.serialize_pem()))?;
                let dto = CertificateBundleDto {
                    delivery: None,
                    id: cid,
                    tenant_id,
                    subjects: subject_strs,
                    chain_pem: cert.pem(),
                    encrypted_key,
                    not_after_unix: 2_000_000_000,
                    source: CertSource::Acme,
                };
                let revision = self.hub.store().upsert_certificate(dto.clone()).await?;
                Ok(IssuedCertRecord {
                    certificate: dto,
                    revision,
                })
            })
        }

        fn upload_custom_certificate(
            &self,
            _tenant_id: TenantId,
            _cert_id: Option<CertId>,
            _subjects: Vec<String>,
            _chain_pem: String,
            _key_pem: SecretText,
        ) -> ApiFuture<'_, IssuedCertRecord> {
            Box::pin(async {
                Err(AcmeError::InvalidInput(
                    "not used in mock issue test".to_owned(),
                ))
            })
        }
    }

    let dir = tempfile::tempdir().unwrap();
    let store = Arc::new(
        RedbCtrlStore::open(dir.path().join("pqc-api.redb"))
            .await
            .unwrap(),
    );
    let cipher = Arc::new(EnvelopeCipher::generate_random(1).unwrap());
    let cluster_ca = Arc::new(
        ClusterCa::load_or_init(store.clone(), cipher.clone(), ClusterCaConfig::default())
            .await
            .unwrap(),
    );
    let admin_token = "noz_admin_pqc_test_token";
    store
        .ensure_bootstrap_admin_token(
            ApiTokenDto {
                id: "tok_admin".to_owned(),
                name: "admin".to_owned(),
                role: ApiTokenRole::Admin,
                tenant_id: None,
                created_at_ms: now_unix_ms(),
                expires_at_ms: None,
            },
            sha256_bytes(admin_token.as_bytes()),
            now_unix_ms(),
        )
        .await
        .unwrap();

    let hub = WatchHub::new(store.clone(), cipher, cluster_ca, WatchHubConfig::default());
    let recorder = Arc::new(RecordingAcmeOps {
        hub: hub.clone(),
        calls: Mutex::new(Vec::new()),
    });

    let (srv_cert_pem, srv_key_pem) = generate_self_signed_leaf("127.0.0.1");
    let identity = ApiTlsIdentity::from_pem(srv_cert_pem.clone(), SecretText::new(srv_key_pem));
    let listen = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
    let mut cfg = CtrlApiConfig::tls_with_pqc(listen, identity, true);
    cfg.default_acme_directory_url = Some(Url::parse("https://acme.example.test/dir").unwrap());

    let handle = CtrlApiServer::with_acme_ops(hub, recorder.clone(), cfg)
        .serve()
        .await
        .unwrap();
    let base_url = format!("https://127.0.0.1:{}", handle.listen_addr().port());

    let ca_der = CertificateDer::from_pem_slice(srv_cert_pem.as_bytes()).unwrap();
    let mut roots = rustls::RootCertStore::empty();
    roots.add(ca_der).unwrap();

    // 1. Classical-only client (X25519/SECP256R1/SECP384R1 without ML-KEM) must be rejected when pqc_strict=true
    let mut classical_provider = aws_lc_rs::default_provider();
    classical_provider.kx_groups = CLASSICAL_KX_GROUPS.to_vec();
    let classical_tls = ClientConfig::builder_with_provider(Arc::new(classical_provider))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots.clone())
        .with_no_client_auth();
    let classical_client = reqwest::Client::builder()
        .no_proxy()
        .tls_backend_preconfigured(classical_tls)
        .timeout(Duration::from_secs(5))
        .build()
        .unwrap();
    assert!(
        classical_client
            .get(format!("{base_url}/healthz"))
            .send()
            .await
            .is_err(),
        "classical-only client must be rejected by pqc_strict CtrlApiServer"
    );

    // 2. PQC client connects cleanly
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
    assert_eq!(
        pqc_client
            .get(format!("{base_url}/healthz"))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );

    // 3. Create tenant & upstream pool with pqc_strict = true
    assert_eq!(
        pqc_client
            .post(format!("{base_url}/api/v1/tenants"))
            .bearer_auth(admin_token)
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

    let up_resp: UpsertRevisionResponse<UpstreamPoolResponse> = pqc_client
        .post(format!("{base_url}/api/v1/upstreams"))
        .bearer_auth(admin_token)
        .json(&UpstreamPoolUpsertRequest {
            id: UpstreamPoolId::new("pool-pqc"),
            tenant_id: Some(TenantId::new("t-pqc")),
            endpoints: vec![UpstreamEndpoint {
                addr: "10.0.0.20:443".to_owned(),
                weight: 1,
                tls: true,
            }],
            lb_policy: LbPolicy::P2cEwma,
            health_check: HealthCheckConfig::default(),
            origin_sni: None,
            origin_mtls: None,
            pqc_strict: true,
        })
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(up_resp.item.pqc_strict);
    assert!(
        store
            .get_upstream_pool(&UpstreamPoolId::new("pool-pqc"))
            .await
            .unwrap()
            .unwrap()
            .pqc_strict
    );

    // 4. Issue cert with explicit key_algorithm & account_key_algorithm
    let issued: CertMutationResponse = pqc_client
        .post(format!("{base_url}/api/v1/certs/issue"))
        .bearer_auth(admin_token)
        .json(&IssueCertRequest {
            private: false,
            tenant_id: Some(TenantId::new("t-pqc")),
            cert_id: Some(CertId::new("cert-pqc-1")),
            subjects: vec!["pqc.example.com".to_owned()],
            directory_url: None,
            challenge_type: Some("http-01".to_owned()),
            key_algorithm: Some("ml-dsa-65".to_owned()),
            account_key_algorithm: Some("ml-dsa-87".to_owned()),
        })
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(
        issued.certificate.key_algorithm.as_deref(),
        Some("ml-dsa-65")
    );
    assert_eq!(
        *recorder.calls.lock().await,
        vec![(Some(KeyAlgorithm::MlDsa65), Some(KeyAlgorithm::MlDsa87))]
    );

    // Invalid key_algorithm yields 400 Bad Request
    let bad_alg = pqc_client
        .post(format!("{base_url}/api/v1/certs/issue"))
        .bearer_auth(admin_token)
        .json(&IssueCertRequest {
            private: false,
            tenant_id: Some(TenantId::new("t-pqc")),
            cert_id: None,
            subjects: vec!["bad.example.com".to_owned()],
            directory_url: None,
            challenge_type: None,
            key_algorithm: Some("not-an-alg".to_owned()),
            account_key_algorithm: None,
        })
        .send()
        .await
        .unwrap();
    assert_eq!(bad_alg.status(), StatusCode::BAD_REQUEST);

    handle.shutdown().await;
}

#[tokio::test]
async fn dns_zones_records_dnssec_gslb_geo_overrides_crud_and_rbac() {
    let dir = tempfile::tempdir().unwrap();
    let store = Arc::new(
        RedbCtrlStore::open(dir.path().join("dns-api.redb"))
            .await
            .unwrap(),
    );
    let (cipher, _) = EnvelopeCipher::generate_kem_1024(1).unwrap();
    let cipher = Arc::new(cipher);
    let cluster_ca = Arc::new(
        ClusterCa::load_or_init(store.clone(), cipher.clone(), ClusterCaConfig::default())
            .await
            .unwrap(),
    );

    let admin_token = format!("noz_admin_{}", bytes_to_hex(&random_bytes::<16>().unwrap()));
    store
        .ensure_bootstrap_admin_token(
            ApiTokenDto {
                id: "tok_admin".to_owned(),
                name: "admin".to_owned(),
                role: ApiTokenRole::Admin,
                tenant_id: None,
                created_at_ms: now_unix_ms(),
                expires_at_ms: None,
            },
            sha256_bytes(admin_token.as_bytes()),
            now_unix_ms(),
        )
        .await
        .unwrap();

    let hub = WatchHub::new(
        store.clone(),
        cipher.clone(),
        cluster_ca,
        WatchHubConfig::default(),
    );
    let acme = Arc::new(
        AcmeManager::with_reqwest_transport(hub.clone(), AcmeManagerConfig::default()).unwrap(),
    );
    let listen = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
    let handle = CtrlApiServer::new(hub.clone(), acme, CtrlApiConfig::plaintext(listen))
        .serve()
        .await
        .unwrap();
    let base_url = format!("http://127.0.0.1:{}", handle.listen_addr().port());
    let client = plaintext_client();

    // Create TenantOperator (t1) and ReadOnly (global) tokens.
    let op_t1_resp: CreateTokenResponse = client
        .post(format!("{base_url}/api/v1/tokens"))
        .bearer_auth(&admin_token)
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
    let op_t1 = op_t1_resp.raw_token.expose_secret().to_owned();

    let ro_resp: CreateTokenResponse = client
        .post(format!("{base_url}/api/v1/tokens"))
        .bearer_auth(&admin_token)
        .json(&CreateTokenRequest {
            name: "ro".to_owned(),
            role: ApiTokenRole::ReadOnly,
            tenant_id: None,
            ttl_secs: None,
        })
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let ro_token = ro_resp.raw_token.expose_secret().to_owned();

    // 1. TenantOperator creates a DNS zone in t1; cross-tenant write rejected.
    let cross = client
        .post(format!("{base_url}/api/v1/dns/zones"))
        .bearer_auth(&op_t1)
        .json(&DnsZoneUpsertRequest {
            id: DnsZoneId::new("z-cross"),
            tenant_id: Some(TenantId::new("t2")),
            origin: "cross.test".to_owned(),
            primary_ns: "ns1.cross.test".to_owned(),
            admin_mbox: "hostmaster.cross.test".to_owned(),
            soa_serial: 1,
            refresh_secs: 3600,
            retry_secs: 600,
            expire_secs: 86400,
            minimum_ttl_secs: 60,
            ns_records: vec!["ns1.cross.test".to_owned()],
            dnssec_enabled: false,
            enabled: true,
        })
        .send()
        .await
        .unwrap();
    assert_eq!(cross.status(), StatusCode::FORBIDDEN);

    let zone_resp: UpsertRevisionResponse<DnsZoneConfig> = client
        .post(format!("{base_url}/api/v1/dns/zones"))
        .bearer_auth(&op_t1)
        .json(&DnsZoneUpsertRequest {
            id: DnsZoneId::new("z1"),
            tenant_id: None,
            origin: "Example.COM.".to_owned(),
            primary_ns: "ns1.example.com".to_owned(),
            admin_mbox: "hostmaster.example.com".to_owned(),
            soa_serial: 2_026_121_501,
            refresh_secs: 3600,
            retry_secs: 600,
            expire_secs: 86400,
            minimum_ttl_secs: 60,
            ns_records: vec!["ns1.example.com".to_owned()],
            dnssec_enabled: false,
            enabled: true,
        })
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(zone_resp.revision, Revision::new(1));
    assert_eq!(zone_resp.item.origin, "example.com");
    assert_eq!(zone_resp.item.tenant_id, TenantId::new("t1"));

    // 2. Records CRUD + CNAME validation (apex CNAME forbidden, non-apex CNAME coexistence conflict).
    let apex_cname = client
        .post(format!("{base_url}/api/v1/dns/zones/z1/records"))
        .bearer_auth(&op_t1)
        .json(&DnsRecordUpsertRequest {
            id: DnsRecordId::new("r-bad-apex"),
            tenant_id: None,
            name: "@".to_owned(),
            ttl: 60,
            geo_view: None,
            asn_filter: Vec::new(),
            enabled: true,
            data: DnsRecordData::CNAME("target.example.com".to_owned()),
        })
        .send()
        .await
        .unwrap();
    assert_eq!(apex_cname.status(), StatusCode::BAD_REQUEST);

    let rec_a: UpsertRevisionResponse<DnsRecordConfig> = client
        .post(format!("{base_url}/api/v1/dns/zones/z1/records"))
        .bearer_auth(&op_t1)
        .json(&DnsRecordUpsertRequest {
            id: DnsRecordId::new("r-www"),
            tenant_id: None,
            name: "www".to_owned(),
            ttl: 120,
            geo_view: None,
            asn_filter: Vec::new(),
            enabled: true,
            data: DnsRecordData::A(Ipv4Addr::new(192, 0, 2, 10)),
        })
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(rec_a.revision, Revision::new(2));

    let cname_conflict = client
        .post(format!("{base_url}/api/v1/dns/zones/z1/records"))
        .bearer_auth(&op_t1)
        .json(&DnsRecordUpsertRequest {
            id: DnsRecordId::new("r-www-cname"),
            tenant_id: None,
            name: "www.example.com.".to_owned(),
            ttl: 120,
            geo_view: None,
            asn_filter: Vec::new(),
            enabled: true,
            data: DnsRecordData::CNAME("cdn.example.com".to_owned()),
        })
        .send()
        .await
        .unwrap();
    assert_eq!(cname_conflict.status(), StatusCode::CONFLICT);

    // 3. Enable DNSSEC -> generates real ECDSAP256SHA256 KSK+ZSK, ML-KEM-1024 sealed at rest, exports DS Type 2.
    let enable_resp: EnableDnssecResponse = client
        .post(format!("{base_url}/api/v1/dns/zones/z1/dnssec/enable"))
        .bearer_auth(&op_t1)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(enable_resp.zone.dnssec_enabled);
    assert_eq!(enable_resp.key_ids.len(), 2);
    assert_eq!(enable_resp.ds_records.len(), 1);
    assert_eq!(enable_resp.ds_records[0].algorithm, 13);
    assert_eq!(enable_resp.ds_records[0].digest_type, 2);
    assert_eq!(enable_resp.ds_records[0].digest_hex.len(), 64);

    let stored_keys = store
        .list_dnssec_keys(Some(&DnsZoneId::new("z1")))
        .await
        .unwrap();
    assert_eq!(stored_keys.len(), 2);
    for sk in &stored_keys {
        assert_eq!(
            sk.encrypted_private_key.algorithm.as_deref(),
            Some(ALG_ML_KEM_1024_HKDF_SHA384_AES_256_GCM)
        );
    }

    // Verify unsealed snapshot has parseable PKCS#8 ECDSAP256SHA256 keys.
    let snap = store.build_dns_snapshot(&cipher).await.unwrap();
    assert_eq!(snap.dnssec_keys.len(), 2);
    for ek in &snap.dnssec_keys {
        ::aws_lc_rs::signature::EcdsaKeyPair::from_pkcs8(
            &::aws_lc_rs::signature::ECDSA_P256_SHA256_FIXED_SIGNING,
            ek.private_key_pkcs8_der.as_slice(),
        )
        .unwrap();
    }

    let ds_resp: ZoneDnssecDsResponse = client
        .get(format!("{base_url}/api/v1/dns/zones/z1/dnssec/ds"))
        .bearer_auth(&ro_token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(ds_resp.dnssec_enabled);
    assert_eq!(ds_resp.ds_records, enable_resp.ds_records);

    // 4. GSLB Pool CRUD + /api/v1/gslb/health
    let pool_resp: UpsertRevisionResponse<GslbPoolConfig> = client
        .post(format!("{base_url}/api/v1/gslb/pools"))
        .bearer_auth(&op_t1)
        .json(&GslbPoolUpsertRequest {
            id: GslbPoolId::new("g1"),
            tenant_id: None,
            endpoints: vec![GslbEndpoint {
                id: "ep1".to_owned(),
                ipv4: Some(Ipv4Addr::new(198, 51, 100, 1)),
                ipv6: None,
                node_id: None,
                country: Some("CN".to_owned()),
                region: None,
                lat_e7: 399_042_000,
                lon_e7: 1_164_074_000,
                asns: vec![4134],
                isp_tags: Vec::new(),
                weight: 100,
                max_conns: 1000,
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
        })
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(pool_resp.item.tenant_id, TenantId::new("t1"));

    // Seed another tenant's pool (t2) and ensure TenantOperator t1 only sees t1 in /api/v1/gslb/health.
    client
        .post(format!("{base_url}/api/v1/gslb/pools"))
        .bearer_auth(&admin_token)
        .json(&GslbPoolUpsertRequest {
            id: GslbPoolId::new("g2"),
            tenant_id: Some(TenantId::new("t2")),
            endpoints: vec![GslbEndpoint {
                id: "ep2".to_owned(),
                ipv4: Some(Ipv4Addr::new(198, 51, 100, 2)),
                ipv6: None,
                node_id: None,
                country: Some("US".to_owned()),
                region: None,
                lat_e7: 0,
                lon_e7: 0,
                asns: Vec::new(),
                isp_tags: Vec::new(),
                weight: 100,
                max_conns: 1000,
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
        })
        .send()
        .await
        .unwrap();

    let health_t1: GslbHealthSnapshot = client
        .get(format!("{base_url}/api/v1/gslb/health"))
        .bearer_auth(&op_t1)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(health_t1.endpoints.len(), 1);
    assert_eq!(health_t1.endpoints[0].pool_id, GslbPoolId::new("g1"));

    // 5. Geo Overrides RBAC: Admin writes, ReadOnly reads, TenantOperator rejected.
    let op_geo = client
        .post(format!("{base_url}/api/v1/dns/geo-overrides"))
        .bearer_auth(&op_t1)
        .json(&GeoOverrideUpsertRequest {
            id: "ov1".to_owned(),
            cidr: "203.0.113.0/24".to_owned(),
            country: Some("CN".to_owned()),
            region: None,
            asn: Some(4837),
            isp_tag: None,
            lat_e7: None,
            lon_e7: None,
        })
        .send()
        .await
        .unwrap();
    assert_eq!(op_geo.status(), StatusCode::FORBIDDEN);

    let bad_cidr = client
        .post(format!("{base_url}/api/v1/dns/geo-overrides"))
        .bearer_auth(&admin_token)
        .json(&GeoOverrideUpsertRequest {
            id: "ov-bad".to_owned(),
            cidr: "203.0.113.0/99".to_owned(),
            country: None,
            region: None,
            asn: None,
            isp_tag: None,
            lat_e7: None,
            lon_e7: None,
        })
        .send()
        .await
        .unwrap();
    assert_eq!(bad_cidr.status(), StatusCode::BAD_REQUEST);

    let geo_resp: UpsertRevisionResponse<GeoOverrideRule> = client
        .post(format!("{base_url}/api/v1/dns/geo-overrides"))
        .bearer_auth(&admin_token)
        .json(&GeoOverrideUpsertRequest {
            id: "ov1".to_owned(),
            cidr: "203.0.113.0/24".to_owned(),
            country: Some("CN".to_owned()),
            region: Some("SH".to_owned()),
            asn: Some(4837),
            isp_tag: Some("cu".to_owned()),
            lat_e7: None,
            lon_e7: None,
        })
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(geo_resp.item.id, "ov1");

    let geo_list: Vec<GeoOverrideRule> = client
        .get(format!("{base_url}/api/v1/dns/geo-overrides"))
        .bearer_auth(&ro_token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(geo_list.len(), 1);

    // 6. Delete zone cascades records & DNSSEC keys.
    let del_zone: DeleteRevisionResponse = client
        .delete(format!("{base_url}/api/v1/dns/zones/z1"))
        .bearer_auth(&op_t1)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(del_zone.deleted);
    assert_eq!(
        store.list_dns_records(None, None).await.unwrap(),
        Vec::new()
    );
    assert_eq!(store.list_dnssec_keys(None).await.unwrap(), Vec::new());

    handle.shutdown().await;
}

#[tokio::test]
async fn external_origin_authentication_is_validated_before_publication() {
    let h = setup_server(None).await;
    h.store
        .upsert_tenant(TenantConfig {
            id: "tenant".into(),
            name: "tenant".into(),
            enabled: true,
            created_at_ms: 0,
            certificates: None,
        })
        .await
        .unwrap();
    let (server, root) = nozdormu_test_pki::server(["origin.test"]);
    let issuer = nozdormu_test_pki::issuer();
    let client = issuer
        .issue(
            &zilliax::Identity::client("edge").unwrap(),
            time::OffsetDateTime::now_utc(),
        )
        .unwrap();
    let publish = async |origin: serde_json::Value, tls: bool| {
        h.client.post(format!("{}/api/v1/upstreams",h.base_url))
            .bearer_auth(&h.admin_token)
            .json(&serde_json::json!({"id":"origin","tenant_id":"tenant","endpoints":[{"addr":"origin.test:443","weight":1,"tls":tls}],"origin_mtls":origin}))
            .send().await.unwrap()
    };
    let external = serde_json::json!({"client_cert_pem":client.chain.pem(),"client_key_pem":client.key_pem(),"ca_pem":root});
    for invalid in [
        serde_json::json!({"client_cert_pem":server.chain.pem(),"client_key_pem":server.key_pem()}),
        serde_json::json!({"client_cert_pem":client.chain.pem(),"client_key_pem":server.key_pem()}),
        serde_json::json!({"ca_pem":server.chain.pem()}),
        serde_json::json!({"ca_pem":format!("{root}{}", client.key_pem())}),
        serde_json::json!({"client_key_pem":client.key_pem(),"ca_pem":root}),
    ] {
        assert!(publish(invalid, true).await.status().is_client_error());
    }
    assert!(
        publish(external.clone(), false)
            .await
            .status()
            .is_client_error()
    );
    assert_eq!(h.store.current_revision().await.unwrap(), Revision::ZERO);
    let public = publish(serde_json::json!({"ca_pem":root}), true)
        .await
        .error_for_status()
        .unwrap()
        .json::<serde_json::Value>()
        .await
        .unwrap();
    assert_eq!(public["item"]["origin_mtls"]["has_client_key"], false);
    let response = publish(external, true)
        .await
        .error_for_status()
        .unwrap()
        .json::<serde_json::Value>()
        .await
        .unwrap();
    assert!(!response.to_string().contains("PRIVATE KEY"));
    assert_eq!(
        response["item"]["origin_mtls"]["client_cert_pem"],
        client.chain.pem()
    );
    h.handle.shutdown().await;
}
