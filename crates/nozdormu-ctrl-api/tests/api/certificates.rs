use super::*;
use serde_json::{Value, json};

#[tokio::test]
async fn automatic_https_uses_grants_and_durable_operations() {
    let h = setup_server(None).await;
    let owner =
        AcmeManager::with_reqwest_transport(h.hub.clone(), AcmeManagerConfig::default()).unwrap();
    let api = format!("{}/api/v1", h.base_url);
    let post = |path: &str, body: Value| {
        h.client
            .post(format!("{api}/{path}"))
            .bearer_auth(&h.admin_token)
            .json(&body)
            .send()
    };
    let get = |path: &str| {
        h.client
            .get(format!("{api}/{path}"))
            .bearer_auth(&h.admin_token)
            .send()
    };
    let tenant = json!({"id":"shop", "name":"Shop", "enabled":true, "certificates":{"domains":["shop.internal", "shop.example.com"],"targets":["pop-a"]}});
    post("tenants", tenant.clone())
        .await
        .unwrap()
        .error_for_status()
        .unwrap();
    let mut site = json!({"id":"app", "tenant_id":"shop", "hosts":["other.internal"], "upstream_pool":"origin"});
    assert_eq!(
        post("sites", site.clone()).await.unwrap().status(),
        StatusCode::FORBIDDEN
    );
    assert!(h.store.get_site(&"app".into()).await.unwrap().is_none());
    site["hosts"] = json!(["App.Shop.Internal.", "*"]);
    let accepted = post("sites", site.clone())
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json::<Value>()
        .await
        .unwrap();
    let binding = &accepted["item"]["automatic_https"];
    assert_eq!(binding.as_object().unwrap().len(), 1);
    let id = binding["app.shop.internal"].as_str().unwrap();
    let path = format!("certs/{id}");
    let status = get(&path)
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json::<Value>()
        .await
        .unwrap();
    assert_eq!(status["generation"], 0);
    assert_eq!(status["pending_targets"], json!(["pop-a"]));
    assert_eq!(owner.check_renewals().await.len(), 1);
    let staged = get(&path)
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json::<Value>()
        .await
        .unwrap();
    assert_eq!(staged["generation"], 1);
    assert_eq!(staged["intent"]["plan"]["source"]["kind"], "private");
    assert!(staged["staged"]["info"]["fingerprint"].is_string());
    assert!(!staged.to_string().contains("encrypted_key"));
    let trust = get("tenants/shop/site-trust")
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json::<Value>()
        .await
        .unwrap();
    assert!(
        trust["root_pem"]
            .as_str()
            .unwrap()
            .contains("BEGIN CERTIFICATE")
    );
    let duplicate = post(
        "certs/issue",
        json!({"tenant_id":"shop", "cert_id":"collision", "subjects":["app.shop.internal"]}),
    );
    let conflict = tokio::time::timeout(Duration::from_secs(2), duplicate)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(conflict.status(), StatusCode::CONFLICT);
    let other = post(
        "tokens",
        json!({"name":"other", "role":"TenantOperator", "tenant_id":"other"}),
    )
    .await
    .unwrap()
    .error_for_status()
    .unwrap()
    .json::<CreateTokenResponse>()
    .await
    .unwrap();
    for method in [reqwest::Method::GET, reqwest::Method::POST] {
        let resp = h
            .client
            .request(method, format!("{api}/{path}"))
            .bearer_auth(other.raw_token.expose_secret())
            .json(&json!({"action":"renew","request_id":"other"}))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    }
    site["upstream_pool"] = json!("replacement");
    post("sites", site.clone())
        .await
        .unwrap()
        .error_for_status()
        .unwrap();
    owner.check_renewals().await;
    let record = || get(&path);
    assert_eq!(
        record().await.unwrap().json::<Value>().await.unwrap(),
        staged
    );
    assert_eq!(
        post(&path, json!({"action":"renew","request_id":""}))
            .await
            .unwrap()
            .status(),
        StatusCode::BAD_REQUEST
    );
    for _ in 0..2 {
        post(&path, json!({"action":"renew","request_id":"deploy-1"}))
            .await
            .unwrap()
            .error_for_status()
            .unwrap();
        owner.check_renewals().await;
    }
    let renewed = record().await.unwrap().json::<Value>().await.unwrap();
    assert_eq!(renewed["generation"], 2);
    assert_eq!(renewed["activity"]["orders"], 0);
    assert_eq!(renewed["activity"]["claims"], 2);
    assert_eq!(renewed["activity"]["retries"], 0);
    let obs = h
        .client
        .post(format!("{}/obs/automation", h.base_url))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json::<nozdormu_proto::ObservationSessionSnapshot>()
        .await
        .unwrap();
    let metrics: std::collections::BTreeMap<_, _> = obs
        .metrics
        .iter()
        .map(|m| (m.name.as_str(), m.current_val))
        .collect();
    assert_eq!(metrics["certificate_claims_total"], 2);
    assert_eq!(
        metrics["certificate_queue_delay_ms_total"],
        renewed["activity"]["queue_delay_ms"].as_u64().unwrap()
    );
    assert_eq!(metrics["certificate_deliveries_total"], 0);
    assert_eq!(metrics["certificate_delivery_lag_ms_total"], 0);
    assert_ne!(
        renewed["staged"]["info"]["fingerprint"],
        staged["staged"]["info"]["fingerprint"]
    );
    post(
        &path,
        json!({"action":"revoke", "fingerprint": renewed["staged"]["info"]["fingerprint"]}),
    )
    .await
    .unwrap()
    .error_for_status()
    .unwrap();
    assert!(h.store.get_certificate(&id.into()).await.unwrap().is_none());
    let revoked = get("tenants/shop/site-trust")
        .await
        .unwrap()
        .json::<Value>()
        .await
        .unwrap();
    assert_eq!(revoked["root_pem"], trust["root_pem"]);
    assert!(
        revoked["crl_pem"]
            .as_str()
            .unwrap()
            .contains("BEGIN X509 CRL")
    );
    site["hosts"] = json!(["app.shop.example.com"]);
    site["automatic_https"] = json!("private");
    post("sites", site.clone())
        .await
        .unwrap()
        .error_for_status()
        .unwrap();
    assert_eq!(
        record().await.unwrap().json::<Value>().await.unwrap()["withdrawn"],
        true
    );
    assert_eq!(owner.check_renewals().await.len(), 1);
    let certs = h.store.list_certificates(None).await.unwrap();
    assert_eq!(certs.len(), 1);
    assert_eq!(certs[0].source, nozdormu_proto::CertSource::Private);
    site["automatic_https"] = json!(false);
    post("sites", site)
        .await
        .unwrap()
        .error_for_status()
        .unwrap();
    assert_eq!(h.store.list_certificates(None).await.unwrap(), Vec::new());
    assert!(owner.check_renewals().await.is_empty());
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
