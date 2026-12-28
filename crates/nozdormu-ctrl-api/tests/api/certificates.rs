use super::*;
use serde_json::{Value, json};

#[tokio::test]
async fn automatic_https_uses_grants_and_durable_operations() {
    let h = setup_server(None).await;
    let owner = AcmeManager::with_reqwest_transport(h.hub.clone(), Default::default()).unwrap();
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
    assert!(h.store.list_certificates(None).await.unwrap().is_empty());
    assert!(owner.check_renewals().await.is_empty());
}
