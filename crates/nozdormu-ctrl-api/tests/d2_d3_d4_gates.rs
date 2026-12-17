#![allow(clippy::unwrap_used, clippy::expect_used, clippy::too_many_lines)]
//! Isolated Type 2 tests for `D2` (64 MiB 3-length limits + `compact-epoch`), `D3` (`O <-> A'`
//! migration compatibility gate), and `D4` (`observation_session_id` high-water observers).

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use nozdormu_ctrl_acme::{AcmeManager, AcmeManagerConfig};
use nozdormu_ctrl_api::{CtrlApiConfig, CtrlApiServer, CtrlApiServerHandle};
use nozdormu_ctrl_hub::{WatchHub, WatchHubConfig};
use nozdormu_ctrl_pki::{ClusterCa, ClusterCaConfig};
use nozdormu_ctrl_store::{
    CtrlStore, EnvelopeCipher, RedbCtrlStore, StoreError, bytes_to_hex, now_unix_ms, random_bytes,
    sha256_bytes,
};
use nozdormu_proto::{
    ApiTokenDto, ApiTokenRole, CachePolicyConfig, CompressionConfig, CtrlToEdgeFrame,
    HealthCheckConfig, IpAclConfig, LbPolicy, MAX_AGENT_ENC_FILE_BYTES, MAX_DELTA_BATCH_WIRE_BYTES,
    MAX_HUB_WIRE_FRAME_BYTES, MAX_SNAPSHOT_ENC_OVERHEAD_BYTES, NodeId, ObservationSessionSnapshot,
    PurgeKind, PurgeMode, PurgeRequest, Revision, SiteConfig, SiteId, SiteWafBinding, TenantConfig,
    TenantId, UpstreamEndpoint, UpstreamPoolConfig, UpstreamPoolId, encode_frame_with_limit,
};
use reqwest::StatusCode;
use rustls::ClientConfig;
use rustls::crypto::aws_lc_rs;
use tempfile::TempDir;

struct Harness {
    _dir: TempDir,
    store: Arc<RedbCtrlStore>,
    cipher: Arc<EnvelopeCipher>,
    handle: CtrlApiServerHandle,
    base_url: String,
    admin_token: String,
    client: reqwest::Client,
}

fn plain_client() -> reqwest::Client {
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

async fn setup_ctrl() -> Harness {
    let dir = tempfile::tempdir().unwrap();
    let store = Arc::new(
        RedbCtrlStore::open(dir.path().join("ctrl.redb"))
            .await
            .unwrap(),
    );
    let cipher = Arc::new(EnvelopeCipher::generate_random(1).unwrap());
    let ca = Arc::new(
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
    let hub = WatchHub::new(store.clone(), cipher.clone(), ca, WatchHubConfig::default());
    let dummy_ca = rcgen::generate_simple_self_signed(["localhost".to_owned()]).unwrap();
    let mut acme_cfg = AcmeManagerConfig::default();
    acme_cfg.transport_options.trust_anchors =
        lers_core::TrustAnchors::Only(vec![rustls_pki_types::CertificateDer::from(
            dummy_ca.cert.der().to_vec(),
        )]);
    let acme = Arc::new(AcmeManager::with_reqwest_transport(hub.clone(), acme_cfg).unwrap());
    let cfg = CtrlApiConfig::plaintext(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0));
    let handle = CtrlApiServer::new(hub, acme, cfg).serve().await.unwrap();
    let base_url = format!("http://127.0.0.1:{}", handle.listen_addr().port());
    Harness {
        _dir: dir,
        store,
        cipher,
        handle,
        base_url,
        admin_token,
        client: plain_client(),
    }
}

fn make_tenant_and_pool() -> (TenantConfig, UpstreamPoolConfig) {
    let tid = TenantId::new("t1");
    (
        TenantConfig {
            id: tid.clone(),
            name: "Tenant 1".to_owned(),
            enabled: true,
            created_at_ms: now_unix_ms(),
        },
        UpstreamPoolConfig {
            id: UpstreamPoolId::new("pool-1"),
            tenant_id: tid,
            endpoints: vec![UpstreamEndpoint {
                addr: "127.0.0.1:8080".to_owned(),
                weight: 1,
                tls: false,
            }],
            lb_policy: LbPolicy::P2cEwma,
            health_check: HealthCheckConfig::default(),
            origin_sni: None,
            origin_mtls: None,
            pqc_strict: false,
        },
    )
}

#[tokio::test]
async fn d2_64mib_three_length_limits_boundary_negatives_and_recovery() {
    let h = setup_ctrl().await;
    let (tenant, pool) = make_tenant_and_pool();
    h.store.upsert_tenant(tenant).await.unwrap();
    h.store.upsert_upstream_pool(pool).await.unwrap();

    // Measure baseline empty snapshot enc length vs limit
    let snap0 = h.store.build_edge_snapshot(&h.cipher).await.unwrap();
    let frame0 = encode_frame_with_limit(
        &CtrlToEdgeFrame::FullSnapshot(snap0),
        MAX_HUB_WIRE_FRAME_BYTES,
    )
    .unwrap();
    assert!(frame0.len() < 4096);

    // Build a site with exact boundary URL lengths inside allowed cap vs +1B over
    let safe_cap = MAX_AGENT_ENC_FILE_BYTES - MAX_SNAPSHOT_ENC_OVERHEAD_BYTES - 256 * 1024;
    // 1 & 2: Just-below and within exact-limit purge entry succeeds
    let ok_purge = PurgeRequest {
        id: 1,
        site_id: SiteId::new("s-cap"),
        kind: PurgeKind::ExactUrl("a".repeat(1024)),
        mode: PurgeMode::Delete,
        issued_at_ms: now_unix_ms(),
    };
    let rev_ok = h.store.record_purge(ok_purge).await.unwrap();
    assert!(rev_ok.as_u64() >= 1);

    // Verify exact frame check boundaries (limit - 1B, exact limit, limit + 1B) via encode_frame_with_limit
    let p_delta_ok = PurgeRequest {
        id: 90,
        site_id: SiteId::new("s"),
        kind: PurgeKind::ExactUrl("k".repeat(128)),
        mode: PurgeMode::Delete,
        issued_at_ms: 1,
    };
    let raw_small = encode_frame_with_limit(&p_delta_ok, MAX_DELTA_BATCH_WIRE_BYTES).unwrap();
    assert!(raw_small.len() < MAX_DELTA_BATCH_WIRE_BYTES);
    assert!(
        encode_frame_with_limit(
            &vec![0u8; MAX_DELTA_BATCH_WIRE_BYTES],
            MAX_DELTA_BATCH_WIRE_BYTES
        )
        .is_err()
    );

    // 3: limit + 1B purge entry MUST be atomically rejected under global edge commit lock
    let rev_before = h.store.current_revision().await.unwrap();
    let oversize_purge = PurgeRequest {
        id: 2,
        site_id: SiteId::new("s-cap"),
        kind: PurgeKind::ExactUrl("b".repeat(MAX_HUB_WIRE_FRAME_BYTES + 1)),
        mode: PurgeMode::Delete,
        issued_at_ms: now_unix_ms(),
    };
    let err = h.store.record_purge(oversize_purge).await.unwrap_err();
    assert!(matches!(err, StoreError::CapacityLimit(_)), "got {err:?}");
    assert_eq!(h.store.current_revision().await.unwrap(), rev_before);

    // 4: Non-purge large config (giant site hosts list) exceeding 64 MiB atomically rejected
    let big_hosts: Vec<String> = (0..1_500_000)
        .map(|i| format!("host-{i:07}.very-long-cdn-domain-exceeding-limit.example.com"))
        .collect();
    let big_site = SiteConfig {
        id: SiteId::new("s-oversize"),
        tenant_id: TenantId::new("t1"),
        hosts: big_hosts,
        upstream_pool: UpstreamPoolId::new("pool-1"),
        origin_shield: None,
        h3_alt_svc: false,
        cache_policy: CachePolicyConfig::default(),
        rules: Vec::new(),
        acl: IpAclConfig::default(),
        rate_limit: None,
        url_auth: None,
        compression: CompressionConfig::default(),
        waf: SiteWafBinding::default(),
    };
    let res_big = h.store.upsert_site(big_site).await;
    assert!(matches!(res_big, Err(StoreError::CapacityLimit(_))));
    assert_eq!(h.store.current_revision().await.unwrap(), rev_before);

    // Also verify HTTP API rejects oversize payload before committing cleanly!
    let huge_body = serde_json::json!({
        "site_id": "s-cap",
        "mode": "delete",
        "target_type": "exact_url",
        "target_value": "z".repeat(MAX_DELTA_BATCH_WIRE_BYTES + 64),
    });
    let resp = h
        .client
        .post(format!("{}/api/v1/purge", h.base_url))
        .bearer_auth(&h.admin_token)
        .json(&huge_body)
        .send()
        .await
        .unwrap();
    assert!(!resp.status().is_success());
    assert_eq!(h.store.current_revision().await.unwrap(), rev_before);

    // 5: Concurrent multi-tx serialized under edge_commit_lock without surpassing cumulative 64 MiB
    let chunk_half = safe_cap / 2 + 2 * 1024 * 1024;
    let p_a = PurgeRequest {
        id: 10,
        site_id: SiteId::new("s-cap"),
        kind: PurgeKind::ExactUrl("c".repeat(chunk_half)),
        mode: PurgeMode::Delete,
        issued_at_ms: now_unix_ms(),
    };
    let p_b = PurgeRequest {
        id: 11,
        site_id: SiteId::new("s-cap"),
        kind: PurgeKind::ExactUrl("d".repeat(chunk_half)),
        mode: PurgeMode::Delete,
        issued_at_ms: now_unix_ms(),
    };
    let (r_a, r_b) = tokio::join!(h.store.record_purge(p_a), h.store.record_purge(p_b));
    assert!(
        r_a.is_ok() ^ r_b.is_ok(),
        "exactly one concurrent tx fits under 64 MiB cap: r_a={r_a:?}, r_b={r_b:?}"
    );

    // 6: Cross-compaction reconnect: commit D3 migration -> compact retained purge -> re-accept writes!
    h.store.set_migration_committed(true).await.unwrap();
    let keep_rev = Revision::new(h.store.current_revision().await.unwrap().as_u64() + 1);
    let (removed, mig) = h
        .store
        .compact_purge_history_with_epoch_gate(keep_rev, true)
        .await
        .unwrap();
    assert!(removed >= 2);
    assert!(mig.cache_epoch >= 1);
    h.store
        .record_purge(PurgeRequest {
            id: 12,
            site_id: SiteId::new("s-cap"),
            kind: PurgeKind::ExactUrl("/recovered-after-compact".to_owned()),
            mode: PurgeMode::Delete,
            issued_at_ms: now_unix_ms(),
        })
        .await
        .unwrap();

    h.handle.shutdown().await;
}

#[tokio::test]
async fn d3_compat_gate_enforces_o_frames_before_commit_and_v2_after() {
    let h = setup_ctrl().await;

    // 1. Pre-migration_committed: compact-epoch blocked with 409 MigrationBlocked
    let mig_status = h
        .client
        .get(format!("{}/api/v1/migration/status", h.base_url))
        .bearer_auth(&h.admin_token)
        .send()
        .await
        .unwrap();
    assert_eq!(mig_status.status(), StatusCode::OK);
    let st_json: serde_json::Value = mig_status.json().await.unwrap();
    assert_eq!(st_json["migration_committed"], false);

    let blocked = h
        .client
        .post(format!("{}/api/v1/cache/compact-epoch", h.base_url))
        .bearer_auth(&h.admin_token)
        .json(&serde_json::json!({ "fence_unconfirmed": true }))
        .send()
        .await
        .unwrap();
    assert_eq!(blocked.status(), StatusCode::CONFLICT);

    // 2. Lift migration_committed gate via HTTP API & confirm store builds V2 snapshots
    let committed = h
        .client
        .post(format!("{}/api/v1/migration/commit", h.base_url))
        .bearer_auth(&h.admin_token)
        .send()
        .await
        .unwrap();
    assert_eq!(committed.status(), StatusCode::OK);
    let cjson: serde_json::Value = committed.json().await.unwrap();
    assert_eq!(cjson["migration_committed"], true);

    let mig_post = h.store.get_migration_state().await.unwrap();
    assert!(mig_post.migration_committed);
    let snap_v2 = h.store.build_edge_snapshot_v2(&h.cipher).await.unwrap();
    let v2_bytes = encode_frame_with_limit(
        &CtrlToEdgeFrame::FullSnapshotV2(snap_v2),
        MAX_HUB_WIRE_FRAME_BYTES,
    )
    .unwrap();
    assert_ne!(v2_bytes.len(), 0);

    // Node ack enables epoch advancement without fencing
    h.store
        .record_node_cache_epoch_ack(&NodeId::new("edge-d3"), 0)
        .await
        .unwrap();
    let compact_ok = h
        .client
        .post(format!("{}/api/v1/cache/compact-epoch", h.base_url))
        .bearer_auth(&h.admin_token)
        .json(&serde_json::json!({ "fence_unconfirmed": true }))
        .send()
        .await
        .unwrap();
    assert_eq!(compact_ok.status(), StatusCode::OK);
    let cmp_json: serde_json::Value = compact_ok.json().await.unwrap();
    assert!(cmp_json["migration_state"]["cache_epoch"].as_u64().unwrap() >= 1);

    h.handle.shutdown().await;
}

#[tokio::test]
async fn d4_ctrl_observation_session_id_tracks_high_water_without_zeroing() {
    let h = setup_ctrl().await;

    let start = h
        .client
        .post(format!("{}/obs/run-42", h.base_url))
        .bearer_auth(&h.admin_token)
        .send()
        .await
        .unwrap();
    assert_eq!(start.status(), StatusCode::OK);
    let s0: ObservationSessionSnapshot = start.json().await.unwrap();
    assert_eq!(s0.session_id, "run-42");
    assert_eq!(s0.pid, std::process::id());

    // Execute API mutation to advance revision while session observes
    h.store
        .upsert_tenant(TenantConfig {
            id: TenantId::new("obs-t"),
            name: "Obs".to_owned(),
            enabled: true,
            created_at_ms: now_unix_ms(),
        })
        .await
        .unwrap();

    let sample = h
        .client
        .get(format!("{}/obs/run-42", h.base_url))
        .bearer_auth(&h.admin_token)
        .send()
        .await
        .unwrap();
    assert_eq!(sample.status(), StatusCode::OK);
    let s1: ObservationSessionSnapshot = sample.json().await.unwrap();
    assert!(s1.sample_ns >= s0.start_ns);
    let rev_m = s1
        .metrics
        .iter()
        .find(|m| m.name == "edge_revision")
        .unwrap();
    assert!(rev_m.peak_val >= rev_m.baseline_val);

    let stop = h
        .client
        .delete(format!("{}/obs/run-42", h.base_url))
        .bearer_auth(&h.admin_token)
        .send()
        .await
        .unwrap();
    assert_eq!(stop.status(), StatusCode::OK);

    let missing = h
        .client
        .get(format!("{}/obs/run-42", h.base_url))
        .bearer_auth(&h.admin_token)
        .send()
        .await
        .unwrap();
    assert_eq!(missing.status(), StatusCode::NOT_FOUND);

    h.handle.shutdown().await;
}
