#![allow(clippy::unwrap_used, clippy::expect_used, clippy::too_many_lines)]
//! Integration tests for `nozdormu-cli` running TOML and YAML `apply`, `nodes token create`,
//! `purge`, `prefetch`, `certs list/upload`, `waf query`, and `status` against a live `CtrlApiServer`.

use std::fs;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::process::Command as StdCommand;
use std::sync::Arc;

use clap::Parser as _;
use nozdormu_cli::{ApplyReport, Cli, ClusterStatusReport, CtrlClient, execute_cli};
use nozdormu_ctrl_acme::{AcmeManager, AcmeManagerConfig};
use nozdormu_ctrl_api::dto::{
    CertSummaryDto, CreateJoinTokenResponse, EnableDnssecResponse, PrefetchApiResponse,
    PurgeApiResponse, WafAuditEventDto, ZoneDnssecDsResponse,
};
use nozdormu_ctrl_api::{ApiTlsIdentity, CtrlApiConfig, CtrlApiServer, CtrlApiServerHandle};
use nozdormu_ctrl_hub::{WatchHub, WatchHubConfig};
use nozdormu_ctrl_pki::{ClusterCa, ClusterCaConfig};
use nozdormu_ctrl_store::{
    CtrlStore, EnvelopeCipher, RedbCtrlStore, bytes_to_hex, now_unix_ms, random_bytes, sha256_bytes,
};
use nozdormu_proto::{
    ApiTokenDto, ApiTokenRole, DnsRecordConfig, DnsZoneConfig, GeoOverrideRule, GslbHealthSnapshot,
    GslbPoolConfig, PurgeKind, PurgeMode, SecretText, SiteId, TenantId, WafProfileId,
};
use rcgen::{CertificateParams, KeyPair, PKCS_ECDSA_P256_SHA256};
use tempfile::TempDir;

struct LiveApi {
    owner: Arc<AcmeManager>,
    dir: TempDir,
    store: Arc<RedbCtrlStore>,
    handle: CtrlApiServerHandle,
    endpoint: String,
    admin_token: String,
    token_file: std::path::PathBuf,
    ca_cert_file: std::path::PathBuf,
}

async fn start_live_tls_api() -> LiveApi {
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

    let admin_token = format!("noz_cli_{}", bytes_to_hex(&random_bytes::<16>().unwrap()));
    let admin_dto = ApiTokenDto {
        id: "tok_cli_admin".to_owned(),
        name: "cli-admin".to_owned(),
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

    let token_file = dir.path().join("admin.token");
    fs::write(&token_file, format!("{admin_token}\n")).unwrap();

    let server_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
    let server_cert = CertificateParams::new(vec!["127.0.0.1".to_owned(), "localhost".to_owned()])
        .unwrap()
        .self_signed(&server_key)
        .unwrap();
    let cert_pem = server_cert.pem();
    let ca_cert_file = dir.path().join("api-ca.pem");
    fs::write(&ca_cert_file, &cert_pem).unwrap();

    let hub = WatchHub::new(store.clone(), cipher, cluster_ca, WatchHubConfig::default());
    let acme = Arc::new(
        AcmeManager::with_reqwest_transport(hub.clone(), AcmeManagerConfig::default()).unwrap(),
    );

    let listen = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
    let cfg = CtrlApiConfig::tls(
        listen,
        ApiTlsIdentity::from_pem(cert_pem, SecretText::new(server_key.serialize_pem())),
    );
    let handle = CtrlApiServer::new(hub, acme.clone(), cfg)
        .serve()
        .await
        .unwrap();
    let endpoint = format!("https://127.0.0.1:{}", handle.listen_addr().port());

    LiveApi {
        owner: acme,
        dir,
        store,
        handle,
        endpoint,
        admin_token,
        token_file,
        ca_cert_file,
    }
}

fn generate_leaf_pem(domain: &str) -> (String, String) {
    let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
    let cert = CertificateParams::new(vec![domain.to_owned()])
        .unwrap()
        .self_signed(&key)
        .unwrap();
    (cert.pem(), key.serialize_pem())
}

async fn run_cli_args(args: &[&str]) -> String {
    let cli = Cli::try_parse_from(args).unwrap();
    let mut buf = Vec::new();
    execute_cli(cli, &mut buf).await.unwrap();
    String::from_utf8(buf).unwrap()
}

#[tokio::test]
async fn cli_toml_and_yaml_apply_and_ops_commands() {
    let api = start_live_tls_api().await;

    let (cert_pem, key_pem) = generate_leaf_pem("toml.example.com");
    let cert_path = api.dir.path().join("toml-cert.pem");
    let key_path = api.dir.path().join("toml-key.pem");
    fs::write(&cert_path, &cert_pem).unwrap();
    fs::write(&key_path, &key_pem).unwrap();

    // 1. Declarative TOML apply
    let toml_manifest = api.dir.path().join("stack.toml");
    fs::write(
        &toml_manifest,
        r#"
[[tenants]]
id = "t-toml"
name = "TOML Tenant"

[[upstreams]]
id = "up-toml"
tenant_id = "t-toml"
lb_policy = "P2cEwma"
endpoints = [{ addr = "127.0.0.1:9000", weight = 1, tls = false }]

[[waf_profiles]]
id = "waf-toml"
tenant_id = "t-toml"
directives = [{ path = "/main.conf", content = "SecRuleEngine On\n" }]

[[certs]]
tenant_id = "t-toml"
cert_id = "cert-toml"
chain_pem_path = "toml-cert.pem"
key_pem_path = "toml-key.pem"

[[sites]]
id = "site-toml"
tenant_id = "t-toml"
hosts = ["toml.example.com"]
upstream_pool = "up-toml"
h3_alt_svc = true
"#,
    )
    .unwrap();

    let out_toml = run_cli_args(&[
        "nozdormu-cli",
        "--endpoint",
        &api.endpoint,
        "--token-file",
        api.token_file.to_str().unwrap(),
        "--ca-cert",
        api.ca_cert_file.to_str().unwrap(),
        "--json",
        "apply",
        "-f",
        toml_manifest.to_str().unwrap(),
    ])
    .await;
    assert!(out_toml.contains("\"sites_applied\": 1"));
    assert!(
        api.store
            .get_site(&SiteId::new("site-toml"))
            .await
            .unwrap()
            .is_some()
    );
    assert!(
        api.store
            .get_waf_profile(&WafProfileId::new("waf-toml"))
            .await
            .unwrap()
            .is_some()
    );

    // 2. Declarative YAML apply (serde-saphyr)
    let (yaml_cert_pem, yaml_key_pem) = generate_leaf_pem("yaml.example.com");
    let yaml_manifest = api.dir.path().join("stack.yaml");
    let yaml_body = format!(
        r#"
tenants:
  - id: t-yaml
    name: YAML Tenant
upstreams:
  - id: up-yaml
    tenant_id: t-yaml
    endpoints:
      - addr: "127.0.0.1:9001"
        weight: 5
        tls: false
waf_profiles:
  - id: waf-yaml
    tenant_id: t-yaml
    directives:
      - path: /rules.conf
        content: "SecRuleEngine DetectionOnly\n"
certs:
  - tenant_id: t-yaml
    cert_id: cert-yaml
    chain_pem: |
{}
    key_pem: |
{}
sites:
  - id: site-yaml
    tenant_id: t-yaml
    hosts:
      - yaml.example.com
    upstream_pool: up-yaml
"#,
        indent_pem(&yaml_cert_pem, 6),
        indent_pem(&yaml_key_pem, 6),
    );
    fs::write(&yaml_manifest, yaml_body).unwrap();

    let out_yaml = run_cli_args(&[
        "nozdormu-cli",
        "--endpoint",
        &api.endpoint,
        "--token",
        &api.admin_token,
        "--ca-cert",
        api.ca_cert_file.to_str().unwrap(),
        "--json",
        "apply",
        "-f",
        yaml_manifest.to_str().unwrap(),
    ])
    .await;
    assert!(out_yaml.contains("\"sites_applied\": 1"));
    assert!(
        api.store
            .get_tenant(&TenantId::new("t-yaml"))
            .await
            .unwrap()
            .is_some()
    );
    assert!(
        api.store
            .get_site(&SiteId::new("site-yaml"))
            .await
            .unwrap()
            .is_some()
    );

    // 3. nodes token create
    let jt_json = run_cli_args(&[
        "nozdormu-cli",
        "--endpoint",
        &api.endpoint,
        "--token",
        &api.admin_token,
        "--ca-cert",
        api.ca_cert_file.to_str().unwrap(),
        "--json",
        "nodes",
        "token",
        "create",
        "--node-id",
        "edge-cli-1",
        "--ttl-secs",
        "900",
    ])
    .await;
    let jt: CreateJoinTokenResponse = serde_json::from_str(&jt_json).unwrap();
    assert_eq!(jt.info.node_id.unwrap().as_str(), "edge-cli-1");

    // 4. purge
    let purge_json = run_cli_args(&[
        "nozdormu-cli",
        "--endpoint",
        &api.endpoint,
        "--token",
        &api.admin_token,
        "--ca-cert",
        api.ca_cert_file.to_str().unwrap(),
        "--json",
        "purge",
        "--site",
        "site-yaml",
        "--kind",
        "prefix",
        "--mode",
        "expire",
        "--target",
        "/assets/",
    ])
    .await;
    let purge_resp: PurgeApiResponse = serde_json::from_str(&purge_json).unwrap();
    assert_eq!(
        purge_resp.purge.kind,
        PurgeKind::Prefix("/assets/".to_owned())
    );
    assert_eq!(purge_resp.purge.mode, PurgeMode::Expire);

    // 5. prefetch
    let prefetch_json = run_cli_args(&[
        "nozdormu-cli",
        "--endpoint",
        &api.endpoint,
        "--token",
        &api.admin_token,
        "--ca-cert",
        api.ca_cert_file.to_str().unwrap(),
        "--json",
        "prefetch",
        "--site",
        "site-yaml",
        "--url",
        "https://yaml.example.com/a.js",
        "--url",
        "https://yaml.example.com/b.css",
    ])
    .await;
    let prefetch_resp: PrefetchApiResponse = serde_json::from_str(&prefetch_json).unwrap();
    assert_eq!(prefetch_resp.prefetch.urls.len(), 2);

    // 6. certs list
    let certs_json = run_cli_args(&[
        "nozdormu-cli",
        "--endpoint",
        &api.endpoint,
        "--token",
        &api.admin_token,
        "--ca-cert",
        api.ca_cert_file.to_str().unwrap(),
        "--json",
        "certs",
        "list",
    ])
    .await;
    let certs: Vec<CertSummaryDto> = serde_json::from_str(&certs_json).unwrap();
    assert_eq!(certs.len(), 2);

    // 7. waf query
    let waf_json = run_cli_args(&[
        "nozdormu-cli",
        "--endpoint",
        &api.endpoint,
        "--token",
        &api.admin_token,
        "--ca-cert",
        api.ca_cert_file.to_str().unwrap(),
        "--json",
        "waf",
        "query",
        "--limit",
        "10",
    ])
    .await;
    let waf_events: Vec<WafAuditEventDto> = serde_json::from_str(&waf_json).unwrap();
    assert_eq!(waf_events.len(), 0);

    // 8. status
    let status_json = run_cli_args(&[
        "nozdormu-cli",
        "--endpoint",
        &api.endpoint,
        "--token",
        &api.admin_token,
        "--ca-cert",
        api.ca_cert_file.to_str().unwrap(),
        "--json",
        "status",
    ])
    .await;
    let status: ClusterStatusReport = serde_json::from_str(&status_json).unwrap();
    assert_eq!(status.health.status, "ok");

    // 9. Compiled binary smoke test against live TLS server
    let endpoint = api.endpoint.clone();
    let tok_path = api.token_file.clone();
    let ca_path = api.ca_cert_file.clone();
    let bin_out = tokio::task::spawn_blocking(move || {
        StdCommand::new(env!("CARGO_BIN_EXE_nozdormu-cli"))
            .args([
                "--endpoint",
                &endpoint,
                "--token-file",
                tok_path.to_str().unwrap(),
                "--ca-cert",
                ca_path.to_str().unwrap(),
                "--json",
                "status",
            ])
            .output()
            .unwrap()
    })
    .await
    .unwrap();
    assert!(
        bin_out.status.success(),
        "nozdormu-cli binary failed: {}",
        String::from_utf8_lossy(&bin_out.stderr)
    );
    let bin_status: ClusterStatusReport = serde_json::from_slice(&bin_out.stdout).unwrap();
    assert_eq!(bin_status.health.status, "ok");

    let _unused: Option<CtrlClient> = None;
    api.handle.shutdown().await;
}

fn indent_pem(pem: &str, spaces: usize) -> String {
    let pad = " ".repeat(spaces);
    pem.lines()
        .map(|l| format!("{pad}{l}"))
        .collect::<Vec<_>>()
        .join("\n")
}

#[tokio::test]
async fn cli_pqc_strict_certs_issue_ml_dsa_upload_and_upstream_manifest() {
    use nozdormu_ctrl_acme::{AcmeError, IssuedCertRecord, KeyAlgorithm};
    use nozdormu_ctrl_api::dto::CertMutationResponse;
    use nozdormu_ctrl_api::{AcmeOps, ApiFuture};
    use nozdormu_ctrl_store::SecretAad;
    use nozdormu_proto::tls::CLASSICAL_KX_GROUPS;
    use nozdormu_proto::{CertId, CertSource, CertificateBundleDto, UpstreamPoolId};
    use rcgen::PKCS_ML_DSA_65;
    use tokio::sync::Mutex;

    struct MockPqcAcmeOps {
        hub: WatchHub,
        recorded: Mutex<Vec<(Option<KeyAlgorithm>, Option<KeyAlgorithm>)>>,
    }

    impl AcmeOps for MockPqcAcmeOps {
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
                self.recorded
                    .lock()
                    .await
                    .push((key_algorithm, account_key_algorithm));
                let kp = KeyPair::generate_for(&PKCS_ML_DSA_65).unwrap();
                let cert = CertificateParams::new(subject_strs.clone())
                    .unwrap()
                    .self_signed(&kp)
                    .unwrap();
                let cid = cert_id.unwrap_or_else(|| CertId::new("cli-pqc-issued"));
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
            Box::pin(async { Err(AcmeError::InvalidInput("unused".to_owned())) })
        }
    }

    let dir = tempfile::tempdir().unwrap();
    let store = Arc::new(
        RedbCtrlStore::open(dir.path().join("cli-pqc.redb"))
            .await
            .unwrap(),
    );
    let cipher = Arc::new(EnvelopeCipher::generate_random(1).unwrap());
    let cluster_ca = Arc::new(
        ClusterCa::load_or_init(store.clone(), cipher.clone(), ClusterCaConfig::default())
            .await
            .unwrap(),
    );
    let admin_token = "noz_cli_pqc_admin";
    store
        .ensure_bootstrap_admin_token(
            ApiTokenDto {
                id: "tok_cli_pqc".to_owned(),
                name: "cli-pqc".to_owned(),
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

    let srv_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
    let srv_cert = CertificateParams::new(vec!["127.0.0.1".to_owned(), "localhost".to_owned()])
        .unwrap()
        .self_signed(&srv_key)
        .unwrap();
    let ca_cert_file = dir.path().join("pqc-api-ca.pem");
    fs::write(&ca_cert_file, srv_cert.pem()).unwrap();

    let hub = WatchHub::new(store.clone(), cipher, cluster_ca, WatchHubConfig::default());
    let recorder = Arc::new(MockPqcAcmeOps {
        hub: hub.clone(),
        recorded: Mutex::new(Vec::new()),
    });

    // 1. PQC-strict CtrlApiServer + --pqc-strict CLI
    let identity =
        ApiTlsIdentity::from_pem(srv_cert.pem(), SecretText::new(srv_key.serialize_pem()));
    let mut cfg = CtrlApiConfig::tls_with_pqc(
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        identity.clone(),
        true,
    );
    cfg.default_acme_directory_url = Some(url::Url::parse("https://acme.pqc.test/dir").unwrap());
    let pqc_handle = CtrlApiServer::with_acme_ops(hub.clone(), recorder.clone(), cfg)
        .serve()
        .await
        .unwrap();
    let pqc_endpoint = format!("https://127.0.0.1:{}", pqc_handle.listen_addr().port());

    // Apply manifest with pqc_strict upstream pool using --pqc-strict
    let manifest_path = dir.path().join("pqc-stack.yaml");
    fs::write(
        &manifest_path,
        r#"
tenants:
  - id: t-pqc
    name: PQC Tenant
upstreams:
  - id: up-pqc
    tenant_id: t-pqc
    pqc_strict: true
    endpoints:
      - addr: "127.0.0.1:9443"
        weight: 1
        tls: true
"#,
    )
    .unwrap();

    let apply_out = run_cli_args(&[
        "nozdormu-cli",
        "--endpoint",
        &pqc_endpoint,
        "--token",
        admin_token,
        "--ca-cert",
        ca_cert_file.to_str().unwrap(),
        "--pqc-strict",
        "--json",
        "apply",
        "-f",
        manifest_path.to_str().unwrap(),
    ])
    .await;
    assert!(apply_out.contains("\"upstreams_applied\": 1"));
    assert!(
        store
            .get_upstream_pool(&UpstreamPoolId::new("up-pqc"))
            .await
            .unwrap()
            .unwrap()
            .pqc_strict
    );

    // Verify CtrlClient::new_with_pqc fetches upstream with pqc_strict = true
    let strict_client = CtrlClient::new_with_pqc(
        &pqc_endpoint,
        SecretText::new(admin_token),
        Some(&ca_cert_file),
        true,
    )
    .unwrap();
    let status = strict_client.status().await.unwrap();
    assert_eq!(status.health.status, "ok");

    // Issue cert via CLI with --key-algorithm ml-dsa-65 --account-key-algorithm ml-dsa-87
    let issue_json = run_cli_args(&[
        "nozdormu-cli",
        "--endpoint",
        &pqc_endpoint,
        "--token",
        admin_token,
        "--ca-cert",
        ca_cert_file.to_str().unwrap(),
        "--pqc-strict",
        "--json",
        "certs",
        "issue",
        "--tenant",
        "t-pqc",
        "--subject",
        "pqc.cli.test",
        "--cert-id",
        "cli-mldsa65",
        "--key-algorithm",
        "ml-dsa-65",
        "--account-key-algorithm",
        "ml-dsa-87",
    ])
    .await;
    let issued: CertMutationResponse = serde_json::from_str(&issue_json).unwrap();
    assert_eq!(
        issued.certificate.key_algorithm.as_deref(),
        Some("ml-dsa-65")
    );
    assert_eq!(
        *recorder.recorded.lock().await,
        vec![(Some(KeyAlgorithm::MlDsa65), Some(KeyAlgorithm::MlDsa87))]
    );

    // certs list returns key_algorithm: Some("ml-dsa-65")
    let certs_json = run_cli_args(&[
        "nozdormu-cli",
        "--endpoint",
        &pqc_endpoint,
        "--token",
        admin_token,
        "--ca-cert",
        ca_cert_file.to_str().unwrap(),
        "--pqc-strict",
        "--json",
        "certs",
        "list",
        "--tenant",
        "t-pqc",
    ])
    .await;
    let certs: Vec<CertSummaryDto> = serde_json::from_str(&certs_json).unwrap();
    assert_eq!(certs.len(), 1);
    assert_eq!(certs[0].key_algorithm.as_deref(), Some("ml-dsa-65"));

    pqc_handle.shutdown().await;

    // 2. Classical-only CtrlApiServer must reject CtrlClient::new_with_pqc(..., true)
    let mut classical_provider = rustls::crypto::aws_lc_rs::default_provider();
    classical_provider.kx_groups = CLASSICAL_KX_GROUPS.to_vec();
    let mut classical_cfg = CtrlApiConfig::tls(
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        identity,
    );
    classical_cfg.provider = Some(Arc::new(classical_provider));
    let acme = Arc::new(
        AcmeManager::with_reqwest_transport(hub.clone(), AcmeManagerConfig::default()).unwrap(),
    );
    let classical_handle = CtrlApiServer::new(hub, acme, classical_cfg)
        .serve()
        .await
        .unwrap();
    let classical_endpoint = format!(
        "https://127.0.0.1:{}",
        classical_handle.listen_addr().port()
    );

    let strict_against_classical = CtrlClient::new_with_pqc(
        &classical_endpoint,
        SecretText::new(admin_token),
        Some(&ca_cert_file),
        true,
    )
    .unwrap();
    assert!(
        strict_against_classical.status().await.is_err(),
        "pqc_strict=true CtrlClient must reject classical-only server"
    );

    // Default CtrlClient::new (pqc_strict=false) falls back cleanly to classical server
    let fallback_client = CtrlClient::new(
        &classical_endpoint,
        SecretText::new(admin_token),
        Some(&ca_cert_file),
    )
    .unwrap();
    assert_eq!(fallback_client.status().await.unwrap().health.status, "ok");

    classical_handle.shutdown().await;
}

#[tokio::test]
async fn cli_dns_gslb_commands_and_declarative_apply() {
    let api = start_live_tls_api().await;
    let ca_str = api.ca_cert_file.to_str().unwrap();
    let tok_str = api.token_file.to_str().unwrap();

    // 1. Declarative apply TOML with dns_zones, dns_records, gslb_pools, geo_overrides
    let manifest_path = api.dir.path().join("dns-apply.toml");
    let toml_manifest = r#"
[[tenants]]
id = "t-dns"
name = "DNS Tenant"

[[geo_overrides]]
id = "ov-cli"
cidr = "203.0.113.0/24"
country = "CN"
region = "SH"
asn = 4837
isp_tag = "cu"

[[gslb_pools]]
id = "pool-cli"
tenant_id = "t-dns"
max_answers = 2
ttl_secs = 30
[[gslb_pools.endpoints]]
id = "ep-sh"
ipv4 = "198.51.100.10"
country = "CN"
region = "SH"
lat_e7 = 312304000
lon_e7 = 1214737000
asns = [4837]
isp_tags = ["cu"]
weight = 100
max_conns = 1000
probe_tls = false
enabled = true

[[dns_zones]]
id = "zone-cli"
tenant_id = "t-dns"
origin = "cli.example.test"
primary_ns = "ns1.cli.example.test"
admin_mbox = "hostmaster.cli.example.test"
ns_records = ["ns1.cli.example.test"]

[[dns_records]]
id = "rec-apex"
zone_id = "zone-cli"
name = "@"
ttl = 60
[dns_records.data.Alias]
gslb_pool_id = "pool-cli"

[[dns_records]]
id = "rec-www"
zone_id = "zone-cli"
name = "www"
ttl = 120
[dns_records.data]
A = "192.0.2.50"
"#;
    fs::write(&manifest_path, toml_manifest).unwrap();

    let apply_out = run_cli_args(&[
        "nozdormu-cli",
        "--endpoint",
        &api.endpoint,
        "--token-file",
        tok_str,
        "--ca-cert",
        ca_str,
        "--json",
        "apply",
        "-f",
        manifest_path.to_str().unwrap(),
    ])
    .await;
    let report: ApplyReport = serde_json::from_str(&apply_out).unwrap();
    assert_eq!(report.tenants_applied, 1);
    assert_eq!(report.dns_zones_applied, 1);
    assert_eq!(report.dns_records_applied, 2);
    assert_eq!(report.gslb_pools_applied, 1);
    assert_eq!(report.geo_overrides_applied, 1);

    // 2. CLI dns zone / record / dnssec / geo-override / gslb commands
    let zones_out = run_cli_args(&[
        "nozdormu-cli",
        "--endpoint",
        &api.endpoint,
        "--token-file",
        tok_str,
        "--ca-cert",
        ca_str,
        "--json",
        "dns",
        "zone",
        "list",
    ])
    .await;
    let zones: Vec<DnsZoneConfig> = serde_json::from_str(&zones_out).unwrap();
    assert_eq!(zones.len(), 1);
    assert_eq!(zones[0].origin, "cli.example.test");

    let recs_out = run_cli_args(&[
        "nozdormu-cli",
        "--endpoint",
        &api.endpoint,
        "--token-file",
        tok_str,
        "--ca-cert",
        ca_str,
        "--json",
        "dns",
        "record",
        "list",
        "--zone",
        "zone-cli",
    ])
    .await;
    let recs: Vec<DnsRecordConfig> = serde_json::from_str(&recs_out).unwrap();
    assert_eq!(recs.len(), 2);

    // Upsert a record via CLI flags
    run_cli_args(&[
        "nozdormu-cli",
        "--endpoint",
        &api.endpoint,
        "--token-file",
        tok_str,
        "--ca-cert",
        ca_str,
        "dns",
        "record",
        "upsert",
        "--zone",
        "zone-cli",
        "--id",
        "rec-txt",
        "--name",
        "verify",
        "--type",
        "TXT",
        "--value",
        "hello-cli",
    ])
    .await;

    // Enable DNSSEC and export DS
    let enable_out = run_cli_args(&[
        "nozdormu-cli",
        "--endpoint",
        &api.endpoint,
        "--token-file",
        tok_str,
        "--ca-cert",
        ca_str,
        "--json",
        "dns",
        "dnssec",
        "enable",
        "zone-cli",
    ])
    .await;
    let enabled: EnableDnssecResponse = serde_json::from_str(&enable_out).unwrap();
    assert!(enabled.zone.dnssec_enabled);
    assert_eq!(enabled.ds_records.len(), 1);

    let ds_out = run_cli_args(&[
        "nozdormu-cli",
        "--endpoint",
        &api.endpoint,
        "--token-file",
        tok_str,
        "--ca-cert",
        ca_str,
        "--json",
        "dns",
        "dnssec",
        "ds",
        "zone-cli",
    ])
    .await;
    let ds: ZoneDnssecDsResponse = serde_json::from_str(&ds_out).unwrap();
    assert_eq!(ds.ds_records, enabled.ds_records);

    // GSLB pool list & health
    let pools_out = run_cli_args(&[
        "nozdormu-cli",
        "--endpoint",
        &api.endpoint,
        "--token-file",
        tok_str,
        "--ca-cert",
        ca_str,
        "--json",
        "gslb",
        "pool",
        "list",
    ])
    .await;
    let pools: Vec<GslbPoolConfig> = serde_json::from_str(&pools_out).unwrap();
    assert_eq!(pools.len(), 1);

    let health_out = run_cli_args(&[
        "nozdormu-cli",
        "--endpoint",
        &api.endpoint,
        "--token-file",
        tok_str,
        "--ca-cert",
        ca_str,
        "--json",
        "gslb",
        "health",
    ])
    .await;
    let health: GslbHealthSnapshot = serde_json::from_str(&health_out).unwrap();
    assert_eq!(health.endpoints.len(), 1);
    assert!(health.endpoints[0].healthy);

    // Geo overrides list + delete
    let ov_out = run_cli_args(&[
        "nozdormu-cli",
        "--endpoint",
        &api.endpoint,
        "--token-file",
        tok_str,
        "--ca-cert",
        ca_str,
        "--json",
        "dns",
        "geo-override",
        "list",
    ])
    .await;
    let ovs: Vec<GeoOverrideRule> = serde_json::from_str(&ov_out).unwrap();
    assert_eq!(ovs.len(), 1);

    run_cli_args(&[
        "nozdormu-cli",
        "--endpoint",
        &api.endpoint,
        "--token-file",
        tok_str,
        "--ca-cert",
        ca_str,
        "dns",
        "geo-override",
        "delete",
        "ov-cli",
    ])
    .await;

    run_cli_args(&[
        "nozdormu-cli",
        "--endpoint",
        &api.endpoint,
        "--token-file",
        tok_str,
        "--ca-cert",
        ca_str,
        "dns",
        "zone",
        "delete",
        "zone-cli",
    ])
    .await;
    assert_eq!(api.store.list_dns_zones(None).await.unwrap(), Vec::new());

    api.handle.shutdown().await;
}

#[tokio::test]
async fn cli_certificate_commands_share_the_site_owner() {
    let api = start_live_tls_api().await;
    let manifest = api.dir.path().join("private.toml");
    fs::write(
        &manifest,
        r#"
[[tenants]]
id="acme"
name="Acme"
certificates={domains=["app.internal"],targets=["edge"]}
[[upstreams]]
id="pool"
tenant_id="acme"
endpoints=[{addr="127.0.0.1:8443",weight=1,tls=true}]
origin_mtls={issuer="private"}
[[sites]]
id="app"
tenant_id="acme"
hosts=["app.internal"]
upstream_pool="pool"
"#,
    )
    .unwrap();
    let call = async |args: &[&str]| {
        let mut command = vec![
            "nozdormu-cli",
            "--endpoint",
            &api.endpoint,
            "--token-file",
            api.token_file.to_str().unwrap(),
            "--ca-cert",
            api.ca_cert_file.to_str().unwrap(),
            "--json",
        ];
        command.extend_from_slice(args);
        serde_json::from_str::<serde_json::Value>(&run_cli_args(&command).await).unwrap()
    };
    let report = call(&["apply", "-f", manifest.to_str().unwrap()]).await;
    let origin = report["origin_clients"]["pool"].as_str().unwrap();
    assert_eq!(origin, "origin:acme:pool");
    let id = report["automatic_https"]["app.internal"].as_str().unwrap();
    let manual = call(&[
        "certs",
        "issue",
        "--tenant",
        "acme",
        "--subject",
        "app.internal",
    ])
    .await;
    assert_eq!(manual["certificate"]["id"], id);
    let first = call(&["certs", "status", id]).await;
    assert_eq!(first["generation"], 1);
    for _ in 0..2 {
        call(&["certs", "renew", id, "--request-id", "same"]).await;
        api.owner.check_renewals().await;
    }
    let second = call(&["certs", "status", id]).await;
    assert_eq!(second["generation"], 2);
    let hash = second["staged"]["info"]["fingerprint"].as_str().unwrap();
    let revoked = call(&["certs", "revoke", id, "--fingerprint", hash]).await;
    assert!(revoked["revocations"][hash].is_number());
    let status = call(&["certs", "status", origin]).await;
    assert_eq!(status["generation"], 1);
    assert_eq!(status["pending_targets"][0], "edge");
    let roots = call(&["certs", "trust", "--tenant", "acme", "--origins"]).await;
    let trust = call(&["certs", "trust", "--tenant", "acme"]).await;
    assert_ne!(roots["root_pem"], trust["root_pem"]);
    assert!(
        trust["root_pem"]
            .as_str()
            .unwrap()
            .starts_with("-----BEGIN CERTIFICATE-----")
    );
    api.handle.shutdown().await;
}
