#![allow(clippy::unwrap_used, clippy::expect_used, clippy::too_many_lines)]
//! Integration tests for `nozdormu-ctrl`: config validation, `--check`, `bootstrap-token`,
//! `0o600` KEK generation, Cluster CA auto-signed Hub TLS, and daemon startup/shutdown smoke test.

#[path = "../../nozdormu-ctrl-pki/tests/support/mod.rs"]
mod support;
use std::fs;
use std::process::Command;
use std::sync::Arc;

use nozdormu_ctrl::{
    BootstrapTokenInput, CtrlConfig, CtrlDaemon, bootstrap_admin_token,
    load_or_generate_kek_with_kem,
};
use nozdormu_ctrl_api::dto::{HealthResponse, UpsertTenantRequest};
use nozdormu_ctrl_pki::{ClusterCa, ClusterCaConfig, ClusterCertAlgorithm};
use nozdormu_ctrl_store::{
    ALG_ML_KEM_1024_HKDF_SHA384_AES_256_GCM, CtrlStore as _, EnvelopeCipher, RedbCtrlStore,
    SecretAad, sha256_hex,
};
use nozdormu_proto::tls::{CLASSICAL_KX_GROUPS, pqc_priority_provider};
use nozdormu_proto::{
    CertId, CertSource, CertificateBundleDto, SecretText, TenantConfig, TenantId,
};
use reqwest::StatusCode;
use rustls::ClientConfig;
use rustls::pki_types::CertificateDer;
use rustls::pki_types::pem::PemObject as _;
use tempfile::TempDir;

fn write_test_config(dir: &TempDir, extra_top_level: &str) -> std::path::PathBuf {
    let data_dir = dir.path().join("data");
    let kek_path = dir.path().join("secrets/master.kek");
    let cfg_path = dir.path().join("ctrl.toml");
    let toml = format!(
        r#"
data_dir = "{data_dir}"
kek_path = "{kek_path}"
{extra_top_level}

[store]
kind = "redb"

[hub]
enroll_addr = "127.0.0.1:0"
mtls_addr = "127.0.0.1:0"

[api]
listen_addr = "127.0.0.1:0"

[acme]
renewal_interval_secs = 60
"#,
        data_dir = data_dir.display(),
        kek_path = kek_path.display(),
    );
    fs::write(&cfg_path, toml).unwrap();
    cfg_path
}

#[test]
fn config_check_binary_and_validation() {
    let dir = tempfile::tempdir().unwrap();
    let cfg_path = write_test_config(&dir, "");
    let cfg = CtrlConfig::from_file(&cfg_path).unwrap();
    assert_eq!(cfg.hub.ca_algorithm, ClusterCertAlgorithm::MlDsa87);
    assert_eq!(cfg.hub.hub_cert_algorithm, ClusterCertAlgorithm::MlDsa65);
    assert_eq!(cfg.hub.node_cert_algorithm, ClusterCertAlgorithm::MlDsa65);
    assert!(!cfg.api.pqc_strict);
    assert!(!cfg.acme.pqc_strict);
    assert_eq!(
        cfg.resolved_kek_kem_path(),
        cfg.data_dir.join("ctrl.kem.key")
    );

    let bin = env!("CARGO_BIN_EXE_nozdormu-ctrl");
    let output = Command::new(bin)
        .args(["--config", cfg_path.to_str().unwrap(), "--check"])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "expected --check to succeed: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    // Invalid mismatched TLS pair must fail --check
    let mut invalid = cfg.clone();
    invalid.api.tls_sans = Some(vec!["invalid host".into()]);
    assert!(invalid.validate().is_err());
    invalid.api.tls_sans = Some(vec![]);
    invalid.api.tls_key_path = Some(dir.path().join("key"));
    invalid.api.tls_cert_path = Some(dir.path().join("cert"));
    assert!(invalid.validate().is_err());
    assert!(!cfg.data_dir.exists());
    let bad_path = dir.path().join("bad.toml");
    fs::write(
        &bad_path,
        format!(
            r#"
data_dir = "{}"
kek_path = "{}"
[store]
kind = "redb"
[hub]
enroll_addr = "127.0.0.1:0"
mtls_addr = "127.0.0.1:0"
tls_cert_path = "/tmp/only-cert.pem"
[api]
listen_addr = "127.0.0.1:0"
"#,
            dir.path().join("d2").display(),
            dir.path().join("k2").display(),
        ),
    )
    .unwrap();
    let bad_out = Command::new(bin)
        .args(["--config", bad_path.to_str().unwrap(), "--check"])
        .output()
        .unwrap();
    assert!(!bad_out.status.success());

    // Invalid ACME default algorithm must fail validation
    let mut bad_acme = cfg;
    bad_acme.acme.default_account_key_algorithm = Some("invalid-pqc-alg".to_owned());
    assert!(bad_acme.validate().is_err());
}

#[tokio::test]
async fn bootstrap_token_subcommand_hash_file_and_idempotency() {
    let dir = tempfile::tempdir().unwrap();
    let cfg_path = write_test_config(&dir, "");
    let cfg = CtrlConfig::from_file(&cfg_path).unwrap();

    // 1. Subcommand generates an Admin token and prints it
    let bin = env!("CARGO_BIN_EXE_nozdormu-ctrl");
    let out = Command::new(bin)
        .args([
            "--config",
            cfg_path.to_str().unwrap(),
            "bootstrap-token",
            "--name",
            "ci-admin",
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "bootstrap-token failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let generated = String::from_utf8(out.stdout).unwrap().trim().to_owned();
    assert!(generated.starts_with("noz_admin_"));

    // 2. Subsequent non-forced bootstrap-token is idempotent (does not overwrite/create)
    let second = bootstrap_admin_token(&cfg, "second", BootstrapTokenInput::Generate, false)
        .await
        .unwrap();
    assert!(!second.created);

    // 3. Forced bootstrap with --token-file creates an additional token
    let tok_file = dir.path().join("extra.tok");
    fs::write(&tok_file, "noz_custom_from_file\n").unwrap();
    let out_file = Command::new(bin)
        .args([
            "--config",
            cfg_path.to_str().unwrap(),
            "bootstrap-token",
            "--force",
            "--token-file",
            tok_file.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(out_file.status.success());

    // 4. Forced bootstrap with --token-hash also works
    let hash_hex = sha256_hex(b"noz_prehashed_secret");
    let hashed = bootstrap_admin_token(
        &cfg,
        "hashed-admin",
        BootstrapTokenInput::HashHex(hash_hex),
        true,
    )
    .await
    .unwrap();
    assert!(hashed.created);
}

#[tokio::test]
async fn daemon_startup_kek_permissions_api_and_graceful_shutdown() {
    const OID_ML_DSA_87_DER: &[u8] = &[
        0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x13,
    ];
    const OID_ML_DSA_65_DER: &[u8] = &[
        0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x12,
    ];

    let dir = tempfile::tempdir().unwrap();
    let raw_bootstrap = "noz_daemon_bootstrap_secret_12345";
    let token_hash = sha256_hex(raw_bootstrap.as_bytes());
    let cfg_path = write_test_config(
        &dir,
        &format!(r#"bootstrap_admin_token_hash = "{token_hash}""#),
    );
    let cfg = CtrlConfig::from_file(&cfg_path).unwrap();

    let handle = CtrlDaemon::start(cfg.clone()).await.unwrap();

    // ML-KEM-1024 NOZKEMK1 file generated with 0o600 permissions
    let kem_path = cfg.resolved_kek_kem_path();
    assert!(kem_path.exists());
    let kem_bytes = fs::read(&kem_path).unwrap();
    assert_eq!(kem_bytes.len(), 4744);
    assert!(kem_bytes.starts_with(b"NOZKEMK1"));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = fs::metadata(&kem_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }

    // WatchHub & API addresses are bound
    let api_addr = handle.api_listen_addr().unwrap();
    let enroll_addr = handle.hub_enroll_addr().unwrap();
    assert!(handle.hub_mtls_addr().is_some());
    assert!(handle.cluster_ca_pem().contains("BEGIN CERTIFICATE"));

    // Cluster CA uses ML-DSA-87 (OID 2.16.840.1.101.3.4.3.19)
    let ca_der = CertificateDer::from_pem_slice(handle.cluster_ca_pem().as_bytes()).unwrap();
    assert!(
        ca_der
            .as_ref()
            .windows(OID_ML_DSA_87_DER.len())
            .any(|w| w == OID_ML_DSA_87_DER),
        "expected Cluster Root CA to use ML-DSA-87"
    );

    // Persisted CA state was sealed using ML-KEM-1024
    let ca_state = handle.store().get_cluster_ca().await.unwrap().unwrap();
    assert_eq!(
        ca_state.encrypted_ca_key.algorithm.as_deref(),
        Some(ALG_ML_KEM_1024_HKDF_SHA384_AES_256_GCM)
    );
    assert!(ca_state.encrypted_ca_key.kem_ciphertext.is_some());

    // Hub TLS identity defaults to ML-DSA-65 leaf signed by ML-DSA-87 CA over PQC TLS
    let mut roots = rustls::RootCertStore::empty();
    roots.add(ca_der).unwrap();
    let hub_tls_cfg = ClientConfig::builder_with_provider(pqc_priority_provider())
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    let hub_client = reqwest::Client::builder()
        .no_proxy()
        .tls_backend_preconfigured(hub_tls_cfg)
        .tls_info(true)
        .build()
        .unwrap();
    let hub_resp = hub_client
        .get(format!(
            "https://127.0.0.1:{}/.well-known/acme-challenge/nonexistent",
            enroll_addr.port()
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(hub_resp.status(), StatusCode::NOT_FOUND);
    let tls_info = hub_resp
        .extensions()
        .get::<reqwest::tls::TlsInfo>()
        .unwrap();
    let peer_der = tls_info.peer_certificate().unwrap();
    assert!(
        peer_der
            .windows(OID_ML_DSA_65_DER.len())
            .any(|w| w == OID_ML_DSA_65_DER),
        "expected auto-signed Hub TLS cert to use ML-DSA-65"
    );

    let tls = rustls::ClientConfig::builder_with_provider(pqc_priority_provider())
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(rustls::RootCertStore::empty())
        .with_no_client_auth();
    let client = reqwest::Client::builder()
        .no_proxy()
        .tls_backend_preconfigured(tls)
        .build()
        .unwrap();
    let health = client
        .get(format!("http://{api_addr}/healthz"))
        .send()
        .await
        .unwrap();
    assert_eq!(health.status(), StatusCode::OK);
    let health_json: HealthResponse = health.json().await.unwrap();
    assert_eq!(health_json.status, "ok");

    // Authenticated API call using bootstrap_admin_token_hash succeeds
    let tenant: TenantConfig = client
        .post(format!("http://{api_addr}/api/v1/tenants"))
        .bearer_auth(raw_bootstrap)
        .json(&UpsertTenantRequest {
            certificates: None,
            id: TenantId::new("smoke-tenant"),
            name: "Smoke Tenant".to_owned(),
            enabled: true,
        })
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(tenant.id.as_str(), "smoke-tenant");

    handle.shutdown().await;
}

#[tokio::test]
async fn legacy_32b_kek_compatibility_and_kem_upgrade() {
    let dir = tempfile::tempdir().unwrap();
    let cfg_path = write_test_config(&dir, "");
    let cfg = CtrlConfig::from_file(&cfg_path).unwrap();
    fs::create_dir_all(&cfg.data_dir).unwrap();
    fs::create_dir_all(cfg.kek_path.parent().unwrap()).unwrap();

    // Seed legacy 32-byte symmetric KEK (key_id = 1) and pre-existing AES-256-GCM records
    let legacy_raw = [0x42u8; 32];
    fs::write(&cfg.kek_path, legacy_raw).unwrap();
    let legacy_cipher = Arc::new(EnvelopeCipher::new(1, legacy_raw).unwrap());

    let store_path = cfg.redb_path().unwrap();
    let store = Arc::new(RedbCtrlStore::open(&store_path).await.unwrap());
    // Seed a legacy ECDSA P-256 Cluster CA sealed with symmetric AES-256-GCM under key_id=1
    let legacy_ca = ClusterCa::load_or_init(
        Arc::clone(&store) as Arc<dyn nozdormu_ctrl_store::CtrlStore>,
        Arc::clone(&legacy_cipher),
        ClusterCaConfig {
            ca_algorithm: ClusterCertAlgorithm::EcdsaP256,
            ..ClusterCaConfig::default()
        },
    )
    .await
    .unwrap();
    drop(legacy_ca);
    let legacy_secret = legacy_cipher
        .seal_text(
            SecretAad::certificate_key("t-legacy", "cert-legacy"),
            &SecretText::new("LEGACY-KEY-PEM"),
        )
        .unwrap();
    assert!(legacy_secret.algorithm.is_none());
    assert!(legacy_secret.kem_ciphertext.is_none());
    store
        .upsert_tenant(TenantConfig {
            certificates: None,
            id: TenantId::new("t-legacy"),
            name: "Legacy".to_owned(),
            enabled: true,
            created_at_ms: 1000,
        })
        .await
        .unwrap();
    store
        .upsert_certificate(CertificateBundleDto {
            delivery: None,
            id: CertId::new("cert-legacy"),
            tenant_id: TenantId::new("t-legacy"),
            subjects: vec!["legacy.example.com".to_owned()],
            chain_pem: "LEGACY-CERT".to_owned(),
            encrypted_key: legacy_secret,
            not_after_unix: 2_000_000_000,
            source: CertSource::Custom,
        })
        .await
        .unwrap();
    drop(store);

    // Boot CtrlDaemon: creates NOZKEMK1 ctrl.kem.key at key_id=1 while loading legacy symmetric key_id=1
    let handle = CtrlDaemon::start(cfg.clone()).await.unwrap();
    let kem_path = cfg.resolved_kek_kem_path();
    assert!(kem_path.exists());
    assert!(fs::read(&kem_path).unwrap().starts_with(b"NOZKEMK1"));

    // Verify upgraded cipher reads legacy records AND seals new records with ML-KEM-1024
    let upgraded_cipher =
        load_or_generate_kek_with_kem(&cfg.kek_path, &kem_path, cfg.kek_key_id).unwrap();
    let stored_legacy = handle
        .store()
        .get_certificate(&CertId::new("cert-legacy"))
        .await
        .unwrap()
        .unwrap();
    assert!(stored_legacy.encrypted_key.algorithm.is_none());
    let decrypted_legacy = upgraded_cipher
        .open_text(
            SecretAad::certificate_key("t-legacy", "cert-legacy"),
            &stored_legacy.encrypted_key,
        )
        .unwrap();
    assert_eq!(decrypted_legacy.expose_secret(), "LEGACY-KEY-PEM");

    let new_sealed = upgraded_cipher
        .seal_text(
            SecretAad::certificate_key("t-legacy", "cert-new"),
            &SecretText::new("NEW-PQC-KEY"),
        )
        .unwrap();
    assert_eq!(new_sealed.key_id, 1);
    assert_eq!(
        new_sealed.algorithm.as_deref(),
        Some(ALG_ML_KEM_1024_HKDF_SHA384_AES_256_GCM)
    );
    assert!(new_sealed.kem_ciphertext.is_some());

    handle.shutdown().await;
}

fn verified_client(ca: &ClusterCa, node: Option<(&str, &SecretText)>) -> reqwest::Client {
    use rustls::pki_types::PrivateKeyDer;
    let builder = ClientConfig::builder_with_provider(pqc_priority_provider())
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(ca.root_cert_store().unwrap());
    let mut tls = match node {
        None => builder.with_no_client_auth(),
        Some((pem, key)) => builder
            .with_client_auth_cert(
                CertificateDer::pem_slice_iter(pem.as_bytes())
                    .collect::<Result<Vec<_>, _>>()
                    .unwrap(),
                PrivateKeyDer::from_pem_slice(key.as_bytes()).unwrap(),
            )
            .unwrap(),
    };
    tls.alpn_protocols = vec![b"h2".to_vec()];
    reqwest::Client::builder()
        .http2_prior_knowledge()
        .no_proxy()
        .tls_backend_preconfigured(tls)
        .tls_info(true)
        .timeout(std::time::Duration::from_secs(3))
        .build()
        .unwrap()
}

async fn served_leaf(client: &reqwest::Client, endpoint: &str) -> reqwest::Result<String> {
    let response = client.get(endpoint).send().await?.error_for_status()?;
    let leaf = zilliax::fingerprint(
        response
            .extensions()
            .get::<reqwest::tls::TlsInfo>()
            .unwrap()
            .peer_certificate()
            .unwrap(),
    );
    response.bytes().await?;
    Ok(leaf)
}

#[tokio::test]
async fn live_control_plane_reloads_trust_and_retains_authenticated_connections() {
    use nozdormu_ctrl_pki::{TrustAction, change_cluster_trust};
    use nozdormu_proto::{EnrollResponse, NodeId, NodeRole};
    use std::time::Duration;
    let dir = TempDir::new().unwrap();
    let extra = if cfg!(feature = "embedded-dns") {
        r#"
[embedded_dns]
enabled = true
dot_addrs = ["127.0.0.1:0"]
doh_addrs = ["127.0.0.1:0"]
tls_sans = ["resolver.internal"]
"#
    } else {
        ""
    };
    let mut cfg = CtrlConfig::from_file(&write_test_config(&dir, extra)).unwrap();
    cfg.api.tls_sans = Some(vec!["admin.internal".into()]);
    let policy = cfg.cluster_policy();
    let handle = CtrlDaemon::start(cfg).await.unwrap();
    let api = format!("https://{}/healthz", handle.api_listen_addr().unwrap());
    let enrollment = format!(
        "https://{}/hub/v1/enroll",
        handle.hub_enroll_addr().unwrap()
    );
    let stream = format!("https://{}/hub/v1/rotate", handle.hub_mtls_addr().unwrap());
    let old = handle.hub().cluster_ca();
    let client = verified_client(&old, None);
    let old_leaf = served_leaf(&client, &api).await.unwrap();
    let enroll_leaf = served_leaf(&client, &enrollment).await.unwrap();
    assert_ne!(old_leaf, enroll_leaf);
    #[cfg(feature = "embedded-dns")]
    let (doh, resolver_leaf) = {
        let endpoint = format!(
            "https://{}/dns-query?dns=D-IBAAABAAAAAAAAA3d3dwdleGFtcGxlBHRlc3QAAAEAAQ",
            handle.embedded_dns_doh_addrs()[0]
        );
        let leaf = served_leaf(&client, &endpoint).await.unwrap();
        assert_ne!(leaf, old_leaf);
        assert_ne!(leaf, enroll_leaf);
        (endpoint, leaf)
    };
    let node = NodeId::new("edge-reload");
    let role = NodeRole::Edge;
    let token = old
        .issue_join_token(Some(node.clone()), role, 60)
        .await
        .unwrap();
    let (request, key) = support::prepare(&old, &node, role, token.raw_token.expose_secret());
    let receipt: EnrollResponse = client
        .post(&enrollment)
        .json(&request)
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    let identity = Some((receipt.node_cert_pem.as_str(), &key));
    let mtls = verified_client(&old, identity);
    let hub_leaf = served_leaf(&mtls, &stream).await.unwrap();
    assert_ne!(enroll_leaf, hub_leaf);
    let change = |action| {
        change_cluster_trust(
            handle.store().as_ref(),
            handle.hub().cipher(),
            &policy,
            action,
        )
    };
    let bundle = change(TrustAction::Prepare).await.unwrap();
    let digest = zilliax::fingerprint(bundle.as_bytes());
    for (action, uses_old) in [
        (TrustAction::Prepare, true),
        (TrustAction::Activate(&digest), false),
        (TrustAction::Rollback(&digest), true),
        (TrustAction::Activate(&digest), false),
        (TrustAction::Retire(&digest), false),
    ] {
        let expected = change(action).await.unwrap();
        let active = tokio::time::timeout(Duration::from_secs(10), async {
            loop {
                let ca = handle.hub().cluster_ca();
                if ca.ca_cert_pem() == expected
                    && (ca.ca_cert_der() == old.ca_cert_der()) == uses_old
                {
                    break ca;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        })
        .await
        .unwrap();
        let fresh = verified_client(&active, None);
        assert_eq!(
            served_leaf(&fresh, &api).await.unwrap() == old_leaf,
            uses_old
        );
        assert_eq!(
            served_leaf(&fresh, &enrollment).await.unwrap() == enroll_leaf,
            uses_old
        );
        #[cfg(feature = "embedded-dns")]
        assert_eq!(
            served_leaf(&fresh, &doh).await.unwrap() == resolver_leaf,
            uses_old
        );
        let renewed = verified_client(&active, identity);
        if matches!(action, TrustAction::Retire(_)) {
            assert!(served_leaf(&renewed, &stream).await.is_err());
            assert!(
                served_leaf(&verified_client(&old, None), &api)
                    .await
                    .is_err()
            );
        } else {
            assert_eq!(
                served_leaf(&renewed, &stream).await.unwrap() == hub_leaf,
                uses_old
            );
        }
        assert_eq!(served_leaf(&client, &api).await.unwrap(), old_leaf);
    }
    handle.shutdown().await;
}

#[tokio::test]
async fn external_api_pair_is_validated_before_reload() {
    use nozdormu_ctrl_pki::Service;
    use std::time::Duration;
    let dir = TempDir::new().unwrap();
    let ca = ClusterCa::load_or_init(
        Arc::new(
            RedbCtrlStore::open(dir.path().join("issuer.redb"))
                .await
                .unwrap(),
        ),
        Arc::new(EnvelopeCipher::new(1, [5; 32]).unwrap()),
        ClusterCaConfig::default(),
    )
    .await
    .unwrap();
    let first = ca.service(Service::Api, ["127.0.0.1"]).await.unwrap();
    let second = ca
        .service(Service::Api, ["127.0.0.1", "localhost"])
        .await
        .unwrap();
    let crt = dir.path().join("server.crt");
    let key = dir.path().join("server.key");
    fs::write(&crt, &first.cert_chain_pem).unwrap();
    fs::write(&key, first.key_pem.expose_secret()).unwrap();
    let mut cfg = CtrlConfig::from_file(&write_test_config(&dir, "")).unwrap();
    cfg.api.tls_cert_path = Some(crt.clone());
    cfg.api.tls_key_path = Some(key.clone());
    let handle = CtrlDaemon::start(cfg).await.unwrap();
    let endpoint = format!("https://{}/healthz", handle.api_listen_addr().unwrap());
    let old = served_leaf(&verified_client(&ca, None), &endpoint)
        .await
        .unwrap();
    fs::write(&crt, &second.cert_chain_pem).unwrap();
    tokio::time::sleep(Duration::from_millis(2300)).await;
    assert_eq!(
        served_leaf(&verified_client(&ca, None), &endpoint)
            .await
            .unwrap(),
        old
    );
    fs::write(&key, second.key_pem.expose_secret()).unwrap();
    let expected = zilliax::Chain::from_pem(second.cert_chain_pem)
        .unwrap()
        .info()
        .unwrap()
        .fingerprint;
    tokio::time::timeout(Duration::from_secs(8), async {
        loop {
            if served_leaf(&verified_client(&ca, None), &endpoint)
                .await
                .unwrap()
                == expected
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    })
    .await
    .unwrap();
    handle.shutdown().await;
}

#[tokio::test]
async fn api_pqc_strict_rejects_classical_only_client_and_accepts_pqc() {
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = CtrlConfig::from_file(&write_test_config(&dir, "")).unwrap();
    cfg.api.tls_sans = Some(Vec::new());
    cfg.api.pqc_strict = true;
    let handle = CtrlDaemon::start(cfg).await.unwrap();
    let ca = handle.hub().cluster_ca();
    let api_addr = handle.api_listen_addr().unwrap();

    // 1. Classical-only client is rejected when api.pqc_strict = true
    let mut classical_provider = (*pqc_priority_provider()).clone();
    classical_provider.kx_groups = CLASSICAL_KX_GROUPS.to_vec();
    let classical_tls = ClientConfig::builder_with_provider(Arc::new(classical_provider))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(ca.root_cert_store().unwrap())
        .with_no_client_auth();
    let classical_client = reqwest::Client::builder()
        .no_proxy()
        .tls_backend_preconfigured(classical_tls)
        .build()
        .unwrap();
    let err = classical_client
        .get(format!("https://127.0.0.1:{}/healthz", api_addr.port()))
        .send()
        .await
        .unwrap_err();
    assert!(err.is_connect() || err.is_request());

    // 2. PQC client connects cleanly
    let pqc_tls = ClientConfig::builder_with_provider(pqc_priority_provider())
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(ca.root_cert_store().unwrap())
        .with_no_client_auth();
    let pqc_client = reqwest::Client::builder()
        .no_proxy()
        .tls_backend_preconfigured(pqc_tls)
        .build()
        .unwrap();
    let resp = pqc_client
        .get(format!("https://127.0.0.1:{}/healthz", api_addr.port()))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    handle.shutdown().await;
}

#[test]
fn embedded_dns_config_validation_behavior() {
    let dir = tempfile::tempdir().unwrap();
    let cfg_path = write_test_config(
        &dir,
        r#"
[embedded_dns]
enabled = true
udp_addrs = ["127.0.0.1:0"]
"#,
    );

    #[cfg(not(feature = "embedded-dns"))]
    {
        let err = CtrlConfig::from_file(&cfg_path).unwrap_err();
        assert!(
            err.to_string().contains("--features embedded-dns"),
            "unexpected error: {err}"
        );
    }

    #[cfg(feature = "embedded-dns")]
    {
        let mut cfg = CtrlConfig::from_file(&cfg_path).unwrap();
        assert!(cfg.embedded_dns.as_ref().is_some_and(|d| d.enabled));
        // Mismatched TLS cert/key paths must fail validation.
        cfg.embedded_dns.as_mut().unwrap().tls_cert_path =
            Some(std::path::PathBuf::from("/tmp/cert.pem"));
        assert!(cfg.validate().is_err());
        let dns = cfg.embedded_dns.as_mut().unwrap();
        dns.tls_key_path = Some("key.pem".into());
        dns.doh_addrs.push("127.0.0.1:0".parse().unwrap());
        dns.tls_sans.push("dns.internal".into());
        assert!(cfg.validate().is_err());
        let dns = cfg.embedded_dns.as_mut().unwrap();
        dns.tls_sans.clear();
        dns.tls_cert_path = None;
        dns.tls_key_path = None;
        dns.tls_acme_tenant = Some("resolver".into());
        assert!(cfg.validate().is_err());
        cfg.embedded_dns.as_mut().unwrap().tls_sans = vec!["127.0.0.1".into()];
        assert!(cfg.validate().is_err());
        cfg.embedded_dns.as_mut().unwrap().tls_sans = vec!["resolver.example.com".into()];
        cfg.validate().unwrap();
    }
}

#[cfg(feature = "embedded-dns")]
#[tokio::test]
async fn daemon_starts_and_drains_embedded_dns_and_resolves_zone() {
    use nozdormu_proto::{DnsRecordConfig, DnsRecordData, DnsRecordId, DnsZoneConfig, DnsZoneId};
    use std::net::Ipv4Addr;
    use tokio::net::UdpSocket;

    let dir = tempfile::tempdir().unwrap();
    let cfg_path = write_test_config(
        &dir,
        r#"
[embedded_dns]
enabled = true
udp_addrs = ["127.0.0.1:0"]
admin_addr = "127.0.0.1:0"
"#,
    );
    let cfg = CtrlConfig::from_file(&cfg_path).unwrap();
    let handle = CtrlDaemon::start(cfg).await.unwrap();

    assert_eq!(handle.embedded_dns_udp_addrs().len(), 1);
    let dns_udp = handle.embedded_dns_udp_addrs()[0];
    let dns_admin = handle.embedded_dns_admin_addr().unwrap();

    // Seed tenant, DNS zone, and A record directly into CtrlStore + notify WatchHub.
    handle
        .store()
        .upsert_tenant(TenantConfig {
            certificates: None,
            id: TenantId::new("t-emb"),
            name: "Embedded".to_owned(),
            enabled: true,
            created_at_ms: 1_000,
        })
        .await
        .unwrap();
    handle
        .store()
        .upsert_dns_zone(DnsZoneConfig {
            id: DnsZoneId::new("z-ctrl-emb"),
            tenant_id: TenantId::new("t-emb"),
            origin: "ctrl-emb.test".to_owned(),
            primary_ns: "ns1.ctrl-emb.test".to_owned(),
            admin_mbox: "hostmaster.ctrl-emb.test".to_owned(),
            soa_serial: 1,
            refresh_secs: 3600,
            retry_secs: 600,
            expire_secs: 86400,
            minimum_ttl_secs: 60,
            ns_records: vec!["ns1.ctrl-emb.test".to_owned()],
            dnssec_enabled: false,
            enabled: true,
        })
        .await
        .unwrap();
    handle
        .store()
        .upsert_dns_record(DnsRecordConfig {
            id: DnsRecordId::new("r-ctrl-emb"),
            zone_id: DnsZoneId::new("z-ctrl-emb"),
            tenant_id: TenantId::new("t-emb"),
            name: "www".to_owned(),
            ttl: 60,
            geo_view: None,
            asn_filter: Vec::new(),
            enabled: true,
            data: DnsRecordData::A(Ipv4Addr::new(203, 0, 113, 44)),
        })
        .await
        .unwrap();
    handle.hub().notify_dns_revision();
    tokio::time::sleep(std::time::Duration::from_millis(80)).await;

    // Query embedded DNS admin /healthz endpoint.
    let http_tls = rustls::ClientConfig::builder_with_provider(pqc_priority_provider())
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(rustls::RootCertStore::empty())
        .with_no_client_auth();
    let http = reqwest::Client::builder()
        .no_proxy()
        .tls_backend_preconfigured(http_tls)
        .build()
        .unwrap();
    let health = http
        .get(format!("http://{dns_admin}/healthz"))
        .send()
        .await
        .unwrap();
    assert_eq!(health.status(), StatusCode::OK);
    let body_text = health.text().await.unwrap();
    assert!(body_text.contains("\"zones_count\":1"), "body: {body_text}");

    // Send a raw DNS A query for `www.ctrl-emb.test.` over UDP.
    let mut query = Vec::new();
    query.extend_from_slice(&0xCAFEu16.to_be_bytes()); // ID
    query.extend_from_slice(&0x0100u16.to_be_bytes()); // RD=1
    query.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT=1
    query.extend_from_slice(&0u16.to_be_bytes()); // ANCOUNT
    query.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT
    query.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT
    query.extend_from_slice(b"\x03www\x08ctrl-emb\x04test\x00");
    query.extend_from_slice(&1u16.to_be_bytes()); // QTYPE = A
    query.extend_from_slice(&1u16.to_be_bytes()); // QCLASS = IN

    let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    sock.send_to(&query, dns_udp).await.unwrap();
    let mut buf = [0u8; 512];
    let (n, _) = sock.recv_from(&mut buf).await.unwrap();
    assert!(n >= 16);
    assert_eq!(&buf[0..2], &0xCAFEu16.to_be_bytes());
    assert_eq!(buf[3] & 0x0F, 0); // RCODE = NoError
    let an_count = u16::from_be_bytes([buf[6], buf[7]]);
    assert_eq!(an_count, 1);
    assert_eq!(&buf[n - 4..n], &[203, 0, 113, 44]);

    handle.shutdown().await;
}
