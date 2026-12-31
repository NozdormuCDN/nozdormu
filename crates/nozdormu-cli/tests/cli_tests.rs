//! Integration tests for `nozdormu-cli` against a lightweight mock Farsight/Nozdormu REST API.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use axum::http::header::AUTHORIZATION;
use axum::http::{HeaderMap, StatusCode};
use axum::routing::{get, post};
use axum::{Json, Router};
use nozdormu_cli::{ApplyManifest, CtrlClient};
use nozdormu_proto::{Revision, SecretText};
use serde_json::{Value, json};
use tokio::net::TcpListener;

async fn spawn_mock_api() -> std::net::SocketAddr {
    let app = Router::new()
        .route(
            "/healthz",
            get(|| async { Json(json!({ "status": "ok", "revision": 7 })) }),
        )
        .route(
            "/api/v1/nodes",
            get(|headers: HeaderMap| async move {
                if headers.get(AUTHORIZATION).and_then(|v| v.to_str().ok())
                    != Some("Bearer test-admin-tok")
                {
                    return (
                        StatusCode::UNAUTHORIZED,
                        Json(json!({ "code": "unauthorized", "error": "invalid token" })),
                    );
                }
                (StatusCode::OK, Json(json!([])))
            }),
        )
        .route(
            "/api/v1/metrics/summary",
            get(|| async { Json(json!({ "sites": [] })) }),
        )
        .route(
            "/api/v1/tenants",
            post(|headers: HeaderMap, Json(body): Json<Value>| async move {
                if headers.get(AUTHORIZATION).and_then(|v| v.to_str().ok())
                    != Some("Bearer test-admin-tok")
                {
                    return (
                        StatusCode::UNAUTHORIZED,
                        Json(json!({ "code": "unauthorized", "error": "invalid token" })),
                    );
                }
                (
                    StatusCode::OK,
                    Json(json!({
                        "id": body["id"],
                        "name": body["name"],
                        "enabled": true,
                        "created_at_ms": 1_798_000_000_000u64
                    })),
                )
            }),
        );

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    addr
}

#[tokio::test]
async fn cli_client_health_status_and_auth_against_mock_api() {
    let addr = spawn_mock_api().await;
    let url = format!("http://{addr}");
    let client = CtrlClient::new(&url, SecretText::new("test-admin-tok"), None).unwrap();

    let status = client.status().await.unwrap();
    assert_eq!(status.health.status, "ok");
    assert_eq!(status.health.revision, Revision::new(7));
    assert!(status.nodes.is_some());

    let bad = CtrlClient::new(&url, SecretText::new("wrong-tok"), None).unwrap();
    assert!(bad.list_nodes().await.is_err());
}

#[test]
fn apply_manifest_parses_toml_and_yaml() {
    let dir = tempfile::tempdir().unwrap();
    let toml_path = dir.path().join("manifest.toml");
    std::fs::write(
        &toml_path,
        r#"
[[tenants]]
id = "acme"
name = "Acme"
"#,
    )
    .unwrap();
    let loaded = ApplyManifest::from_file(&toml_path).unwrap();
    assert_eq!(loaded.tenants.len(), 1);
    assert_eq!(loaded.tenants[0].id.as_str(), "acme");

    let yaml_path = dir.path().join("manifest.yaml");
    std::fs::write(&yaml_path, "tenants:\n  - id: beta\n    name: Beta\n").unwrap();
    let loaded_yaml = ApplyManifest::from_file(&yaml_path).unwrap();
    assert_eq!(loaded_yaml.tenants.len(), 1);
    assert_eq!(loaded_yaml.tenants[0].id.as_str(), "beta");
}
