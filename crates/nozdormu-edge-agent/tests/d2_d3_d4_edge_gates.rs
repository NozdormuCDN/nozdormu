#![allow(clippy::unwrap_used, clippy::expect_used, clippy::too_many_lines)]
//! Type 2 isolated tests for `nozdormu-edge-agent`:
//! - 5-cutpoint 2-phase key-ring & snapshot persistence recovery (5/5) + Cutpoint 3 disk reload
//! - `oversize_isolated` (`503` on data plane while admin/`WatchHub` live) & compacted recovery
//! - `D3` `compat_mode` (`NOZSNAP2`) vs post-`migration_committed` (`NOZSNAP3`)
//! - `D4` `observation_session_id` on `/obs/{session_id}`.

use std::fs;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;

use bytes::Bytes;
use http::{Method, Request, StatusCode};
use http_body_util::{BodyExt as _, Full};
use hyper::client::conn::http1;
use hyper_util::rt::TokioIo;
use nozdormu_edge_agent::{
    AdminServerConfig, AgentStatus, ClusterStateApplier, MetricsRegistry, PersistCutpoint,
    SnapshotCipher, spawn_admin_server,
};
use nozdormu_edge_cache::{CacheConfig, CacheEngine};
use nozdormu_edge_proxy::{ConnContext, IngressProtocol, ProxyPipeline};
use nozdormu_edge_tls::{SniCertRouter, TlsIngressState};
use nozdormu_edge_upstream::{UpstreamPoolManager, empty_body};
use nozdormu_edge_waf::WafProfilePool;
use nozdormu_proto::{
    CachePolicyConfig, CompressionConfig, EdgeClusterSnapshot, EdgeClusterSnapshotV2,
    EdgeSiteConfig, EdgeUpstreamPoolConfig, HealthCheckConfig, IpAclConfig, LbPolicy,
    MAX_AGENT_ENC_FILE_BYTES, ObservationSessionSnapshot, PurgeKind, PurgeMode, PurgeRequest,
    Revision, SiteId, SiteWafBinding, TenantId, UpstreamEndpoint, UpstreamPoolId,
};
use tempfile::TempDir;
use tokio::net::TcpStream;

fn sample_edge_snap(rev: u64, host: &str) -> EdgeClusterSnapshot {
    EdgeClusterSnapshot {
        revision: Revision::new(rev),
        sites: vec![EdgeSiteConfig {
            id: SiteId::new("site-d2"),
            tenant_id: TenantId::new("t-d2"),
            hosts: vec![host.to_owned()],
            upstream_pool: UpstreamPoolId::new("pool-d2"),
            origin_shield: None,
            h3_alt_svc: false,
            cache_policy: CachePolicyConfig::default(),
            rules: Vec::new(),
            acl: IpAclConfig::default(),
            rate_limit: None,
            url_auth: None,
            compression: CompressionConfig::default(),
            waf: SiteWafBinding::default(),
        }],
        upstreams: vec![EdgeUpstreamPoolConfig {
            id: UpstreamPoolId::new("pool-d2"),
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
        }],
        waf_profiles: Vec::new(),
        certificates: Vec::new(),
        purge_watermarks: Vec::new(),
        node_auth_epoch: 0,
    }
}

fn make_applier(
    dir: &std::path::Path,
) -> (
    Arc<ClusterStateApplier>,
    Arc<ProxyPipeline>,
    Arc<SnapshotCipher>,
) {
    let key_path = dir.join("snapshot.key");
    let snap_path = dir.join("snapshot.enc");
    let cipher =
        Arc::new(SnapshotCipher::load_or_generate_for_snapshot(&key_path, &snap_path).unwrap());
    let upstreams = Arc::new(UpstreamPoolManager::new());
    let tls_state = Arc::new(TlsIngressState::new(Arc::new(SniCertRouter::new())).unwrap());
    let waf_pool = Arc::new(WafProfilePool::new());
    let cache = Arc::new(CacheEngine::open(CacheConfig::default()).unwrap());
    let pipeline = Arc::new(
        ProxyPipeline::new(Arc::clone(&upstreams), tls_state.http01_responder().clone())
            .with_cache(Arc::clone(&cache))
            .with_waf_pool(Arc::clone(&waf_pool)),
    );
    let applier = Arc::new(ClusterStateApplier::new(
        tls_state,
        upstreams,
        Arc::clone(&pipeline),
        waf_pool,
        cache,
        None,
        Arc::clone(&cipher),
        snap_path,
    ));
    (applier, pipeline, cipher)
}

#[tokio::test]
async fn d2_edge_5_cutpoint_keyring_and_snapshot_persistence_recovery() {
    let dir = TempDir::new().unwrap();
    let key_path = dir.path().join("snapshot.key");
    let snap_path = dir.path().join("snapshot.enc");
    let (applier, _pipeline, cipher) = make_applier(dir.path());
    cipher.set_compat_mode(false);

    let v1 = EdgeClusterSnapshotV2 {
        cache_epoch: 1,
        earliest_valid_cache_epoch: 1,
        snapshot: sample_edge_snap(1, "v1.example.test"),
    };
    cipher.save_snapshot_v2(&snap_path, &v1).unwrap();
    let k1 = cipher.active_key_id();

    // Cutpoint 1: AfterNewKeyWrittenBeforeSnapshot (old key & v1 snapshot survive cleanly)
    let v2 = EdgeClusterSnapshotV2 {
        cache_epoch: 1,
        earliest_valid_cache_epoch: 1,
        snapshot: sample_edge_snap(2, "v2.example.test"),
    };
    assert!(
        cipher
            .rotate_key_and_save_snapshot_v2(
                &key_path,
                &snap_path,
                &v2,
                PersistCutpoint::AfterNewKeyWrittenBeforeSnapshot,
            )
            .is_err()
    );
    let reopened1 = SnapshotCipher::load_or_generate(&key_path).unwrap();
    assert!(reopened1.ring_key_ids().contains(&k1));
    assert_eq!(
        reopened1
            .load_snapshot_v2(&snap_path)
            .unwrap()
            .unwrap()
            .snapshot
            .revision,
        Revision::new(1)
    );

    // Cutpoint 2: AfterSnapshotWrittenBeforeRename (.tmp written, authoritative snapshot.enc untouched)
    assert!(
        cipher
            .rotate_key_and_save_snapshot_v2(
                &key_path,
                &snap_path,
                &v2,
                PersistCutpoint::AfterSnapshotWrittenBeforeRename,
            )
            .is_err()
    );
    let reopened2 = SnapshotCipher::load_or_generate(&key_path).unwrap();
    assert_eq!(
        reopened2
            .load_snapshot_v2(&snap_path)
            .unwrap()
            .unwrap()
            .snapshot
            .revision,
        Revision::new(1)
    );

    // Cutpoint 3: AfterNewSnapshotRenamedBeforePublish -> reconcile_disk_after_publish_failure reloads disk state!
    assert!(
        cipher
            .rotate_key_and_save_snapshot_v2(
                &key_path,
                &snap_path,
                &v2,
                PersistCutpoint::AfterNewSnapshotRenamedBeforePublish,
            )
            .is_err()
    );
    applier
        .reconcile_disk_after_publish_failure()
        .await
        .unwrap();
    assert_eq!(applier.current_revision().await, Revision::new(2));

    // Cutpoint 4: Normal full completion (`PersistCutpoint::None`)
    let v3 = EdgeClusterSnapshotV2 {
        cache_epoch: 2,
        earliest_valid_cache_epoch: 1,
        snapshot: sample_edge_snap(3, "v3.example.test"),
    };
    cipher
        .rotate_key_and_save_snapshot_v2(&key_path, &snap_path, &v3, PersistCutpoint::None)
        .unwrap();
    let k3 = cipher.active_key_id();
    assert_ne!(k3, k1);

    // Cutpoint 5: DuringOldKeyGc fails safely, then gc_old_keys retains rollback key k1
    assert!(
        cipher
            .rotate_key_and_save_snapshot_v2(
                &key_path,
                &snap_path,
                &v3,
                PersistCutpoint::DuringOldKeyGc
            )
            .is_err()
    );
    cipher.gc_old_keys(&key_path, &[k1]).unwrap();
    let reopened_final = SnapshotCipher::load_or_generate(&key_path).unwrap();
    assert!(reopened_final.ring_key_ids().contains(&k1));
    assert_eq!(
        reopened_final
            .load_snapshot_v2(&snap_path)
            .unwrap()
            .unwrap()
            .snapshot
            .revision,
        Revision::new(3)
    );
}

#[tokio::test]
async fn d2_d3_edge_compat_mode_and_oversize_isolation_503_recovery() {
    let dir = TempDir::new().unwrap();
    let snap_path = dir.path().join("snapshot.enc");
    let (applier, pipeline, _cipher) = make_applier(dir.path());

    // D3 compat_mode == true writes O's NOZSNAP2
    applier.set_compat_mode(true);
    applier
        .apply_full_snapshot(sample_edge_snap(1, "compat.example.test"))
        .await
        .unwrap();
    let raw_v2 = fs::read(&snap_path).unwrap();
    assert!(raw_v2.starts_with(b"NOZSNAP2"));

    // Post-migration_committed writes NOZSNAP3 with cache_epoch
    applier.set_compat_mode(false);
    applier
        .apply_full_snapshot_v2(
            EdgeClusterSnapshotV2 {
                cache_epoch: 7,
                earliest_valid_cache_epoch: 3,
                snapshot: sample_edge_snap(2, "v3.example.test"),
            },
            true,
        )
        .await
        .unwrap();
    let raw_v3 = fs::read(&snap_path).unwrap();
    assert!(raw_v3.starts_with(b"NOZSNAP3"));
    assert_eq!(applier.cache_epoch(), 7);

    // Oversize snapshot (> 64 MiB): enter_oversize_isolation causes business traffic 503 while
    // keeping WatchHub / applier recovery path open
    let mut huge = sample_edge_snap(3, "huge.example.test");
    huge.purge_watermarks.push(PurgeRequest {
        id: 99,
        site_id: SiteId::new("site-d2"),
        kind: PurgeKind::ExactUrl("x".repeat(MAX_AGENT_ENC_FILE_BYTES + 128)),
        mode: PurgeMode::Delete,
        issued_at_ms: 1000,
    });
    assert!(
        applier
            .apply_full_snapshot_v2(
                EdgeClusterSnapshotV2 {
                    cache_epoch: 7,
                    earliest_valid_cache_epoch: 3,
                    snapshot: huge,
                },
                true,
            )
            .await
            .is_err()
    );
    applier.enter_oversize_isolation().await;
    assert!(applier.is_oversize_isolated());
    assert!(!pipeline.is_data_plane_ready());

    let conn_ctx = ConnContext {
        client_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 12345),
        local_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 80),
        is_tls: false,
        tls_sni: None,
        protocol: IngressProtocol::Http1,
    };
    let req = Request::builder()
        .method(Method::GET)
        .uri("/check")
        .header(http::header::HOST, "v3.example.test")
        .body(empty_body())
        .unwrap();
    let resp503 = pipeline.handle(req, &conn_ctx).await;
    assert_eq!(resp503.status(), StatusCode::SERVICE_UNAVAILABLE);

    // Subsequent compacted FullSnapshotV2 restores readiness cleanly!
    applier
        .apply_full_snapshot_v2(
            EdgeClusterSnapshotV2 {
                cache_epoch: 8,
                earliest_valid_cache_epoch: 8,
                snapshot: sample_edge_snap(4, "recovered.example.test"),
            },
            true,
        )
        .await
        .unwrap();
    assert!(!applier.is_oversize_isolated());
    assert!(pipeline.is_data_plane_ready());
}

#[tokio::test]
async fn d4_edge_admin_observation_session_tracks_peaks_read_only() {
    let metrics = Arc::new(MetricsRegistry::new());
    let status = Arc::new(AgentStatus::default());
    let admin = spawn_admin_server(
        AdminServerConfig {
            listen_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        },
        Arc::clone(&metrics),
        Arc::clone(&status),
    )
    .await
    .unwrap();

    let stream = TcpStream::connect(admin.listen_addr()).await.unwrap();
    let (mut sender, conn) = http1::handshake(TokioIo::new(stream)).await.unwrap();
    tokio::spawn(async move {
        let _ = conn.await;
    });

    let post_resp = sender
        .send_request(
            Request::builder()
                .method(Method::POST)
                .uri("/obs/edge-obs-1")
                .body(Full::new(Bytes::new()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(post_resp.status(), StatusCode::OK);
    let b0 = post_resp.into_body().collect().await.unwrap().to_bytes();
    let s0: ObservationSessionSnapshot = serde_json::from_slice(&b0).unwrap();

    metrics
        .requests_total
        .fetch_add(7, std::sync::atomic::Ordering::Relaxed);
    metrics
        .active_connections
        .store(3, std::sync::atomic::Ordering::Relaxed);

    let get_resp = sender
        .send_request(
            Request::builder()
                .method(Method::GET)
                .uri("/obs/edge-obs-1")
                .body(Full::new(Bytes::new()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(get_resp.status(), StatusCode::OK);
    let b1 = get_resp.into_body().collect().await.unwrap().to_bytes();
    let s1: ObservationSessionSnapshot = serde_json::from_slice(&b1).unwrap();
    assert_eq!(s1.pid, std::process::id());
    assert!(s1.sample_ns >= s0.start_ns);
    let req_m = s1
        .metrics
        .iter()
        .find(|m| m.name == "requests_total")
        .unwrap();
    assert_eq!(req_m.baseline_val, 0);
    assert_eq!(req_m.peak_val, 7);
    assert_eq!(
        metrics
            .requests_total
            .load(std::sync::atomic::Ordering::Relaxed),
        7
    );

    let _ = sender
        .send_request(
            Request::builder()
                .method(Method::DELETE)
                .uri("/obs/edge-obs-1")
                .body(Full::new(Bytes::new()))
                .unwrap(),
        )
        .await
        .unwrap();
    admin.shutdown().await;
}
