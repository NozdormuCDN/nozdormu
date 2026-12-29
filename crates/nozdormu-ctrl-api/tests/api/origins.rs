use super::*;
use serde_json::{Value, json};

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
    let publish = async |origin: Value, tls: bool| {
        h.client
            .post(format!("{}/api/v1/upstreams", h.base_url))
            .bearer_auth(&h.admin_token)
            .json(&json!({
                "id": "origin",
                "tenant_id": "tenant",
                "endpoints": [{"addr": "origin.test:443", "weight": 1, "tls": tls}],
                "origin_mtls": origin,
            }))
            .send()
            .await
            .unwrap()
    };
    let external = json!({"client_cert_pem":client.chain.pem(),"client_key_pem":client.key_pem(),"ca_pem":root});
    for invalid in [
        json!({"client_cert_pem":server.chain.pem(),"client_key_pem":server.key_pem()}),
        json!({"client_cert_pem":client.chain.pem(),"client_key_pem":server.key_pem()}),
        json!({"ca_pem":server.chain.pem()}),
        json!({"ca_pem":format!("{root}{}", client.key_pem())}),
        json!({"client_key_pem":client.key_pem(),"ca_pem":root}),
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
    let public = publish(json!({"ca_pem":root}), true)
        .await
        .error_for_status()
        .unwrap()
        .json::<Value>()
        .await
        .unwrap();
    assert_eq!(public["item"]["origin_mtls"]["has_client_key"], false);
    let response = publish(external, true)
        .await
        .error_for_status()
        .unwrap()
        .json::<Value>()
        .await
        .unwrap();
    assert!(!response.to_string().contains("PRIVATE KEY"));
    assert_eq!(
        response["item"]["origin_mtls"]["client_cert_pem"],
        client.chain.pem()
    );
    let mut managed = json!({"issuer":"private"});
    assert_eq!(
        publish(managed.clone(), true).await.status(),
        StatusCode::CONFLICT
    );
    managed["takeover"] = json!(true);
    publish(managed, true).await.error_for_status().unwrap();
    h.handle.shutdown().await;
}

#[tokio::test]
async fn managed_origin_binding_uses_tenant_trust_and_survives_owner_changes() {
    let h = setup_server(None).await;
    let mut tenant = TenantConfig {
        id: "shop".into(),
        name: "Shop".into(),
        enabled: true,
        created_at_ms: 0,
        certificates: None,
    };
    let api = format!("{}/api/v1", h.base_url);
    let post = |path: &str, body: Value| {
        h.client
            .post(format!("{api}/{path}"))
            .bearer_auth(&h.admin_token)
            .json(&body)
            .send()
    };
    let get = async |path: &str| {
        h.client
            .get(format!("{api}/{path}"))
            .bearer_auth(&h.admin_token)
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json::<Value>()
            .await
            .unwrap()
    };
    let mut pool = json!({
        "id": "payments",
        "tenant_id": "shop",
        "endpoints": [{"addr": "127.0.0.1:8443", "weight": 1, "tls": true}],
        "origin_mtls": {"issuer": "private"},
    });
    assert_eq!(
        post("upstreams", pool.clone()).await.unwrap().status(),
        StatusCode::FORBIDDEN
    );
    h.store.upsert_tenant(tenant.clone()).await.unwrap();
    for bad in [
        json!({"issuer":"public"}),
        json!({"issuer":"private", "client_key_pem":"key"}),
    ] {
        let mut invalid = pool.clone();
        invalid["origin_mtls"] = bad;
        assert!(
            post("upstreams", invalid)
                .await
                .unwrap()
                .status()
                .is_client_error()
        );
    }
    let accepted = post("upstreams", pool.clone())
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json::<Value>()
        .await
        .unwrap();
    let id = accepted["item"]["origin_mtls"]["managed"].as_str().unwrap();
    assert_eq!(id, "origin:shop:payments");
    let path = format!("certs/{id}");
    assert_eq!(get(&path).await["generation"], 0);
    let owner = || {
        AcmeManager::with_reqwest_transport(h.hub.clone(), AcmeManagerConfig::default()).unwrap()
    };
    let (a, b) = (owner(), owner());
    tokio::join!(a.check_renewals(), b.check_renewals());
    let issued = get(&path).await;
    assert_eq!(issued["generation"], 1);
    let first = issued["staged"]["info"]["fingerprint"].as_str().unwrap();
    assert!(issued["next_action"].is_number());
    let item = get("upstreams/payments").await;
    assert!(!item.to_string().contains("PRIVATE KEY"));
    assert!(!issued.to_string().contains("encrypted_key"));
    let identity = zilliax::Identity::new(zilliax::Profile::Client)
        .with_uri("urn:nozdormu:origin:shop:payments")
        .unwrap();
    let chain =
        zilliax::Chain::from_pem(item["origin_mtls"]["client_cert_pem"].as_str().unwrap()).unwrap();
    let anchors = get("tenants/shop/origin-trust").await;
    let trust = zilliax::Trust::from_pem(anchors["root_pem"].as_str().unwrap()).unwrap();
    let now = time::OffsetDateTime::now_utc();
    chain.verify(&identity, &trust, now).unwrap();
    let sites = h.hub.cluster_ca().site_issuer(&tenant.id).await.unwrap();
    assert!(
        chain
            .verify(
                &identity,
                &zilliax::Trust::from_pem(sites.root_pem()).unwrap(),
                now
            )
            .is_err()
    );
    assert_eq!(chain.info().unwrap().fingerprint, first);
    let (_, root) = nozdormu_test_pki::server(["origin.internal"]);
    pool["origin_mtls"]["ca_pem"] = json!(root);
    pool["origin_sni"] = json!("origin.internal");
    post("upstreams", pool.clone())
        .await
        .unwrap()
        .error_for_status()
        .unwrap();
    tenant.certificates = Some(nozdormu_proto::CertificatePolicy {
        domains: std::collections::BTreeSet::new(),
        targets: Some(["p1".into()].into()),
    });
    h.store.upsert_tenant(tenant.clone()).await.unwrap();
    owner().check_renewals().await;
    let changed = get(&path).await;
    assert_eq!(changed["staged"], issued["staged"]);
    assert_eq!(changed["pending_targets"], json!(["p1"]));
    let before = h.store.build_edge_snapshot(h.hub.cipher()).await.unwrap();
    assert_eq!(before.certificates, Vec::new());
    assert_eq!(before.upstreams.len(), 1);
    for _ in 0..2 {
        post(&path, json!({"action":"renew","request_id":"rotate"}))
            .await
            .unwrap()
            .error_for_status()
            .unwrap();
        owner().check_renewals().await;
    }
    let renewed = get(&path).await;
    assert_eq!(renewed["generation"], 2);
    let hash = &renewed["staged"]["info"]["fingerprint"];
    assert_ne!(hash, first);
    let item = get("upstreams/payments").await;
    let chain =
        zilliax::Chain::from_pem(item["origin_mtls"]["client_cert_pem"].as_str().unwrap()).unwrap();
    chain
        .verify(&identity, &trust, time::OffsetDateTime::now_utc())
        .unwrap();
    post(&path, json!({"action":"revoke","fingerprint":hash}))
        .await
        .unwrap()
        .error_for_status()
        .unwrap();
    let withdrawn = h.store.build_edge_snapshot(h.hub.cipher()).await.unwrap();
    assert_eq!(withdrawn.upstreams, Vec::new());
    let revoked = get("tenants/shop/origin-trust").await;
    let crl = revoked["crl_pem"].as_str().unwrap();
    assert!(
        chain
            .verify(
                &identity,
                &trust.with_crls(crl).unwrap(),
                time::OffsetDateTime::now_utc()
            )
            .is_err()
    );
    tenant.enabled = false;
    h.store.upsert_tenant(tenant.clone()).await.unwrap();
    owner().check_renewals().await;
    assert_eq!(get(&path).await["withdrawn"], true);
    tenant.enabled = true;
    h.store.upsert_tenant(tenant).await.unwrap();
    owner().check_renewals().await;
    assert_eq!(get(&path).await["generation"], 3);
    let deleted = h
        .client
        .delete(format!("{api}/{path}"))
        .bearer_auth(&h.admin_token)
        .send()
        .await
        .unwrap();
    assert_eq!(deleted.status(), StatusCode::CONFLICT);
    pool["origin_mtls"] = json!({"ca_pem":root});
    post("upstreams", pool)
        .await
        .unwrap()
        .error_for_status()
        .unwrap();
    owner().check_renewals().await;
    assert_eq!(get(&path).await["withdrawn"], true);
    assert_eq!(
        get("upstreams/payments").await["origin_mtls"]["has_client_key"],
        false
    );
    h.handle.shutdown().await;
}
