#![allow(clippy::unwrap_used, clippy::expect_used, clippy::too_many_lines)]
//! Unit and subsystem integration tests for `nozdormu-edge-agent`.

use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;
use std::time::Duration;

use http::{Method, StatusCode};
use nozdormu_edge_agent::{
    AccessLogConfig, AccessLogEntry, AccessLogWriter, AdminServerConfig, AgentConfig, AgentError,
    AgentStatus, ClusterStateApplier, EdgeAgent, EdgeTelemetrySink, MetricsRegistry,
    SnapshotCipher, spawn_admin_server,
};
use nozdormu_edge_cache::{CacheConfig, CacheEngine, CacheStatus};
use nozdormu_edge_proxy::{
    IngressProtocol, ProxyPipeline, ProxyTelemetry as _, RequestOutcomeKind, RequestTelemetryEvent,
};
use nozdormu_edge_tls::{SniCertRouter, TlsIngressState};
use nozdormu_edge_upstream::UpstreamPoolManager;
use nozdormu_edge_waf::WafProfilePool;
use nozdormu_proto::{
    CachePolicyConfig, CertId, CertSource, CompressionConfig, EdgeCertificateBundle,
    EdgeClusterSnapshot, EdgeConfigDeltaOp, EdgeRevisionEvent, EdgeSiteConfig,
    EdgeUpstreamPoolConfig, EnrollRequest, HealthCheckConfig, IpAclConfig, LbPolicy, NodeId,
    PurgeKind, PurgeMode, PurgeRequest, Revision, SecretText, SiteId, SiteWafBinding, TenantId,
    UpstreamEndpoint, UpstreamPoolId,
};
use rcgen::{CertifiedKey as RcgenCertifiedKey, generate_simple_self_signed};
use rustls::ServerConfig;
use rustls::crypto::aws_lc_rs as rustls_aws_lc_rs;
use rustls::pki_types::PrivateKeyDer;
use rustls::pki_types::pem::PemObject as _;
use tempfile::TempDir;
use tokio::net::TcpListener;
use tokio::sync::mpsc;
use tokio_rustls::TlsAcceptor;

#[test]
fn snapshot_cipher_generates_0600_key_seals_and_detects_tampering() {
    let dir = TempDir::new().unwrap();
    let key_path = dir.path().join("snapshot.key");
    let enc_path = dir.path().join("snapshot.enc");

    let cipher = SnapshotCipher::load_or_generate(&key_path).unwrap();
    assert!(key_path.is_file());
    let key_bytes = std::fs::read(&key_path).unwrap();
    assert_eq!(key_bytes.len(), 4744);
    assert_eq!(&key_bytes[..8], b"NOZKEMK1");

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = std::fs::metadata(&key_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }

    let snap = EdgeClusterSnapshot {
        revision: Revision::new(7),
        sites: Vec::new(),
        upstreams: Vec::new(),
        waf_profiles: Vec::new(),
        certificates: Vec::new(),
        purge_watermarks: Vec::new(),
        node_auth_epoch: 3,
    };

    cipher.save_snapshot(&enc_path, &snap).unwrap();
    let sealed_raw = std::fs::read(&enc_path).unwrap();
    assert!(sealed_raw.len() >= 1620);
    assert_eq!(&sealed_raw[..8], b"NOZSNAP2");

    let restored = cipher.load_snapshot(&enc_path).unwrap().unwrap();
    assert_eq!(restored, snap);

    // Reloading from persisted key works identically.
    let reloaded_cipher = SnapshotCipher::load_or_generate(&key_path).unwrap();
    assert_eq!(
        reloaded_cipher.load_snapshot(&enc_path).unwrap().unwrap(),
        snap
    );

    // Tampered ciphertext must fail AEAD authentication.
    let mut raw = std::fs::read(&enc_path).unwrap();
    let last = raw.len() - 1;
    raw[last] ^= 0xFF;
    std::fs::write(&enc_path, &raw).unwrap();
    assert!(matches!(
        reloaded_cipher.load_snapshot(&enc_path),
        Err(AgentError::Crypto(_))
    ));
}

#[test]
fn snapshot_cipher_v2_rejects_truncated_and_tampered_fields() {
    let dir = TempDir::new().unwrap();
    let key_path = dir.path().join("snapshot.key");
    let cipher = SnapshotCipher::load_or_generate(&key_path).unwrap();
    let snap = EdgeClusterSnapshot {
        revision: Revision::new(11),
        sites: Vec::new(),
        upstreams: Vec::new(),
        waf_profiles: Vec::new(),
        certificates: Vec::new(),
        purge_watermarks: Vec::new(),
        node_auth_epoch: 9,
    };
    let sealed = cipher.seal(&snap).unwrap();
    assert_eq!(&sealed[..8], b"NOZSNAP2");

    // Truncated payloads at various boundaries must fail with AgentError::Crypto, never panic.
    for trunc_len in [0usize, 4, 7, 8, 100, 1576, 1592, 1604, 1619] {
        assert!(
            matches!(
                cipher.open(&sealed[..trunc_len]),
                Err(AgentError::Crypto(_))
            ),
            "expected truncation error for len {trunc_len}"
        );
    }

    // Wrong magic header.
    let mut bad_magic = sealed.clone();
    bad_magic[7] = b'9';
    assert!(matches!(
        cipher.open(&bad_magic),
        Err(AgentError::Crypto(_))
    ));

    // Tampered ML-KEM-1024 ciphertext (offset 8..1576).
    let mut bad_kem = sealed.clone();
    bad_kem[100] ^= 0x5A;
    assert!(matches!(cipher.open(&bad_kem), Err(AgentError::Crypto(_))));

    // Tampered HKDF salt (offset 1576..1592).
    let mut bad_salt = sealed.clone();
    bad_salt[1580] ^= 0xA5;
    assert!(matches!(cipher.open(&bad_salt), Err(AgentError::Crypto(_))));

    // Tampered AES-GCM nonce (offset 1592..1604).
    let mut bad_nonce = sealed.clone();
    bad_nonce[1595] ^= 0x0F;
    assert!(matches!(
        cipher.open(&bad_nonce),
        Err(AgentError::Crypto(_))
    ));

    // Tampered ciphertext body / tag (offset 1604..).
    let mut bad_ct = sealed;
    bad_ct[1604] ^= 0x01;
    assert!(matches!(cipher.open(&bad_ct), Err(AgentError::Crypto(_))));

    // Malformed key files must fail with AgentError::Crypto.
    let bad_key_path = dir.path().join("bad.key");
    std::fs::write(&bad_key_path, b"NOZKEMK1short").unwrap();
    assert!(matches!(
        SnapshotCipher::load_or_generate(&bad_key_path),
        Err(AgentError::Crypto(_))
    ));
    std::fs::write(&bad_key_path, b"not-hex-and-wrong-len").unwrap();
    assert!(matches!(
        SnapshotCipher::load_or_generate(&bad_key_path),
        Err(AgentError::Crypto(_))
    ));
}

#[test]
fn snapshot_cipher_lossless_migration_from_legacy_32b_and_64hex_nozsnap1() {
    let dir = TempDir::new().unwrap();
    let key_path = dir.path().join("snapshot.key");
    let enc_path = dir.path().join("snapshot.enc");

    let legacy_raw_key = [0x42u8; 32];
    let legacy_cipher = SnapshotCipher::from_raw_key(&legacy_raw_key).unwrap();
    let legacy_snap = EdgeClusterSnapshot {
        revision: Revision::new(5),
        sites: Vec::new(),
        upstreams: Vec::new(),
        waf_profiles: Vec::new(),
        certificates: Vec::new(),
        purge_watermarks: Vec::new(),
        node_auth_epoch: 1,
    };
    let legacy_sealed = legacy_cipher.seal(&legacy_snap).unwrap();
    assert_eq!(&legacy_sealed[..8], b"NOZSNAP1");

    std::fs::write(&key_path, legacy_raw_key).unwrap();
    std::fs::write(&enc_path, &legacy_sealed).unwrap();

    // First boot with legacy 32B key + existing NOZSNAP1 snapshot:
    // Must decrypt NOZSNAP1 AND keep 32B snapshot.key intact on disk!
    let c1 = SnapshotCipher::load_or_generate_for_snapshot(&key_path, &enc_path).unwrap();
    assert_eq!(std::fs::read(&key_path).unwrap().len(), 32);
    assert_eq!(c1.load_snapshot(&enc_path).unwrap().unwrap(), legacy_snap);

    // Simulate an offline crash / restart BEFORE any NOZSNAP2 save happens:
    // Legacy 32B key is still on disk and NOZSNAP1 remains readable!
    let c2 = SnapshotCipher::load_or_generate_for_snapshot(&key_path, &enc_path).unwrap();
    assert_eq!(std::fs::read(&key_path).unwrap().len(), 32);
    assert_eq!(c2.load_snapshot(&enc_path).unwrap().unwrap(), legacy_snap);

    // First NOZSNAP2 save atomically writes snapshot.enc (NOZSNAP2) and upgrades snapshot.key (NOZKEMK1).
    let upgraded_snap = EdgeClusterSnapshot {
        revision: Revision::new(6),
        ..legacy_snap
    };
    c2.save_snapshot(&enc_path, &upgraded_snap).unwrap();

    let upgraded_enc = std::fs::read(&enc_path).unwrap();
    assert_eq!(&upgraded_enc[..8], b"NOZSNAP2");
    let upgraded_key = std::fs::read(&key_path).unwrap();
    assert_eq!(upgraded_key.len(), 4744);
    assert_eq!(&upgraded_key[..8], b"NOZKEMK1");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = std::fs::metadata(&key_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }

    // Subsequent restart reads NOZKEMK1 + NOZSNAP2 cleanly.
    let c3 = SnapshotCipher::load_or_generate_for_snapshot(&key_path, &enc_path).unwrap();
    assert_eq!(c3.load_snapshot(&enc_path).unwrap().unwrap(), upgraded_snap);

    // Also verify 64-hex legacy key migration and immediate upgrade when no snapshot.enc exists.
    let dir2 = TempDir::new().unwrap();
    let hex_key_path = dir2.path().join("snapshot.key");
    let missing_enc_path = dir2.path().join("snapshot.enc");
    let hex_key = "ab".repeat(32);
    std::fs::write(&hex_key_path, hex_key.as_bytes()).unwrap();
    let _c_no_snap =
        SnapshotCipher::load_or_generate_for_snapshot(&hex_key_path, &missing_enc_path).unwrap();
    let upgraded_now = std::fs::read(&hex_key_path).unwrap();
    assert_eq!(upgraded_now.len(), 4744);
    assert_eq!(&upgraded_now[..8], b"NOZKEMK1");
}

#[tokio::test]
async fn access_log_drops_when_saturated_and_flushes_all_queued_on_shutdown() {
    let dir = TempDir::new().unwrap();
    let log_path = dir.path().join("access.log");

    // 1. Saturated bounded queue never blocks and reports false for overflow.
    let (writer, handle) = AccessLogWriter::spawn(&AccessLogConfig {
        sink: nozdormu_edge_agent::AccessLogSink::File(log_path.clone()),
        path: log_path.clone(),
        format: nozdormu_edge_agent::AccessLogFormat::Json,
        channel_capacity: 2,
        flush_interval: Duration::from_secs(60),
        batch_size: 16,
    })
    .unwrap();

    let metrics = Arc::new(MetricsRegistry::new());
    let sink = EdgeTelemetrySink::new(Arc::clone(&metrics), Some(writer.clone()));
    for i in 0..50 {
        sink.record_request(RequestTelemetryEvent {
            site_id: SiteId::new("site-1"),
            client_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
            method: Method::GET,
            host: "cdn.example.com".to_owned(),
            path: format!("/p/{i}"),
            protocol: IngressProtocol::Http2,
            status: StatusCode::OK,
            cache_status: Some(CacheStatus::Hit),
            cache_revalidated: false,
            outcome: RequestOutcomeKind::Normal,
            bytes_in: 10,
            bytes_out: 200,
            duration_us: 150,
            trace_id: None,
        });
    }
    drop(sink);
    drop(writer);
    handle.shutdown().await;

    let raw = std::fs::read_to_string(&log_path).unwrap();
    let lines: Vec<&str> = raw.lines().collect();
    let drops = metrics
        .access_log_drops_total
        .load(std::sync::atomic::Ordering::Relaxed);
    assert_eq!(lines.len() + usize::try_from(drops).unwrap(), 50);
    for line in &lines {
        let parsed: AccessLogEntry = serde_json::from_str(line).unwrap();
        assert_eq!(parsed.site_id, "site-1");
        assert_eq!(parsed.status, 200);
        assert_eq!(parsed.cache_status.as_deref(), Some("HIT"));
    }
}

#[tokio::test]
async fn metrics_prometheus_endpoint_and_applier_roundtrip() {
    let dir = TempDir::new().unwrap();
    let key_path = dir.path().join("snapshot.key");
    let enc_path = dir.path().join("snapshot.enc");
    let cipher = Arc::new(SnapshotCipher::load_or_generate(&key_path).unwrap());

    let tls_state = Arc::new(TlsIngressState::new(Arc::new(SniCertRouter::new())).unwrap());
    let upstreams = Arc::new(UpstreamPoolManager::new());
    let waf_pool = Arc::new(WafProfilePool::new());
    let cache = Arc::new(CacheEngine::open(CacheConfig::default()).unwrap());
    let pipeline = Arc::new(
        ProxyPipeline::new(Arc::clone(&upstreams), tls_state.challenges().clone())
            .with_cache(Arc::clone(&cache))
            .with_waf_pool(Arc::clone(&waf_pool)),
    );

    let applier = ClusterStateApplier::new(
        Arc::clone(&tls_state),
        Arc::clone(&upstreams),
        Arc::clone(&pipeline),
        Arc::clone(&waf_pool),
        Arc::clone(&cache),
        None,
        Arc::clone(&cipher),
        enc_path.clone(),
    );

    let RcgenCertifiedKey { cert, signing_key } =
        generate_simple_self_signed(vec!["app.example.com".to_owned()]).unwrap();

    let snap = EdgeClusterSnapshot {
        revision: Revision::new(1),
        sites: vec![EdgeSiteConfig {
            automatic_https: std::collections::BTreeMap::new(),
            id: SiteId::new("site-a"),
            tenant_id: TenantId::new("t1"),
            hosts: vec!["app.example.com".to_owned()],
            upstream_pool: UpstreamPoolId::new("pool-a"),
            origin_shield: None,
            cache_policy: CachePolicyConfig::default(),
            rules: Vec::new(),
            acl: IpAclConfig::default(),
            rate_limit: None,
            url_auth: None,
            compression: CompressionConfig::default(),
            waf: SiteWafBinding::default(),
            h3_alt_svc: false,
        }],
        upstreams: vec![EdgeUpstreamPoolConfig {
            id: UpstreamPoolId::new("pool-a"),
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
        certificates: vec![EdgeCertificateBundle {
            delivery: None,
            id: CertId::new("cert-a"),
            tenant_id: TenantId::new("t1"),
            subjects: vec!["app.example.com".to_owned()],
            chain_pem: cert.pem(),
            key_pem: SecretText::new(signing_key.serialize_pem()),
            not_after_unix: 2_000_000_000,
            source: CertSource::Custom,
        }],
        purge_watermarks: Vec::new(),
        node_auth_epoch: 1,
    };

    let rev = applier.apply_full_snapshot(snap).await.unwrap();
    assert_eq!(rev, Revision::new(1));
    assert!(
        pipeline
            .sites_snapshot()
            .resolve("app.example.com")
            .is_some()
    );
    assert!(
        tls_state
            .sni_router()
            .resolve_host("app.example.com")
            .is_some()
    );

    let rev2 = applier
        .apply_delta_batch(
            Revision::new(1),
            Revision::new(2),
            vec![EdgeRevisionEvent {
                revision: Revision::new(2),
                timestamp_ms: 1000,
                op: EdgeConfigDeltaOp::Purge(PurgeRequest {
                    id: 1,
                    site_id: SiteId::new("site-a"),
                    kind: PurgeKind::EntireSite,
                    mode: PurgeMode::Delete,
                    issued_at_ms: 1000,
                }),
            }],
        )
        .await
        .unwrap();
    assert_eq!(rev2, Revision::new(2));

    let restored = cipher.load_snapshot(&enc_path).unwrap().unwrap();
    assert_eq!(restored.revision, Revision::new(2));
    assert_eq!(restored.purge_watermarks.len(), 1);

    // Admin Prometheus /metrics check
    let metrics = Arc::new(MetricsRegistry::new());
    metrics.record_event(&RequestTelemetryEvent {
        site_id: SiteId::new("site-a"),
        client_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
        method: Method::GET,
        host: "app.example.com".to_owned(),
        path: "/".to_owned(),
        protocol: IngressProtocol::Http1,
        status: StatusCode::FORBIDDEN,
        cache_status: None,
        cache_revalidated: false,
        outcome: RequestOutcomeKind::WafBlocked,
        bytes_in: 50,
        bytes_out: 120,
        duration_us: 300,
        trace_id: None,
    });
    let status = Arc::new(AgentStatus::default());
    status
        .applied_rev
        .store(2, std::sync::atomic::Ordering::Relaxed);
    let admin = spawn_admin_server(
        AdminServerConfig {
            listen_addr: std::net::SocketAddr::from(([127, 0, 0, 1], 0)),
        },
        Arc::clone(&metrics),
        status,
    )
    .await
    .unwrap();

    let prom = metrics.render_prometheus();
    assert!(prom.contains("nozdormu_edge_requests_total 1"));
    assert!(prom.contains("nozdormu_edge_waf_blocks_total 1"));
    assert!(prom.contains("nozdormu_edge_site_requests_total{site=\"site-a\"} 1"));

    admin.shutdown().await;
    tls_state.shutdown();
}

#[tokio::test]
async fn cluster_pqc_enroll_watch_snapshot_v2_and_cert_rotation_e2e() {
    use nozdormu_ctrl_hub::{HubServer, HubServerConfig, WatchHub, WatchHubConfig};
    use nozdormu_ctrl_pki::{ClusterCa, ClusterCaConfig};
    use nozdormu_ctrl_store::{CtrlStore, EnvelopeCipher, RedbCtrlStore};
    use nozdormu_proto::{NodeCsr, NodeRole};
    use zilliax::{Credentials, Enrollment, Identity, Profile};
    let node_id = NodeId::new("edge-pqc-1");
    let dir = TempDir::new().unwrap();
    let store: Arc<dyn CtrlStore> = Arc::new(
        RedbCtrlStore::open(dir.path().join("ctrl.redb"))
            .await
            .unwrap(),
    );
    let cipher = Arc::new(EnvelopeCipher::new(1, [0x3B; 32]).unwrap());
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
        cipher,
        Arc::clone(&ca),
        WatchHubConfig::default(),
    );
    let tls = ca
        .service(
            nozdormu_ctrl_pki::Service::WatchHub,
            ["localhost", "127.0.0.1"],
        )
        .await
        .unwrap();
    let server = HubServer::new(
        hub.clone(),
        HubServerConfig {
            enroll_addr: "127.0.0.1:0".parse().unwrap(),
            mtls_addr: "127.0.0.1:0".parse().unwrap(),
            http01_addr: None,
            tls_identity: tls,
            mtls_tls_identity: None,
            provider: None,
        },
    )
    .serve()
    .await
    .unwrap();
    let token = ca
        .issue_join_token(Some(node_id.clone()), NodeRole::Edge, 300)
        .await
        .unwrap();
    let mut cfg = AgentConfig::new(
        node_id.clone(),
        dir.path().join("edge"),
        format!("https://{}", server.enroll_addr()),
        format!("https://{}", server.mtls_addr()),
    );
    cfg.join_token = Some(token.raw_token.expose_secret().to_owned());
    cfg.ctrl_ca_pem = Some(ca.ca_cert_pem().to_owned());
    let identity_dir = cfg.state_dir.join("identity");
    let mut identity = Identity::new(Profile::Client)
        .with_uri(node_id.identity_uri())
        .unwrap();
    identity.algorithm = ca.node_algorithm();
    let pending = Enrollment::prepare(&identity_dir, &identity).unwrap();
    let issued = ca
        .enroll_node(EnrollRequest {
            join_token: token.raw_token,
            request: NodeCsr {
                node_id: node_id.clone(),
                role: NodeRole::Edge,
                operation: pending.operation().to_owned(),
                csr_pem: pending.csr().to_owned(),
            },
        })
        .await
        .unwrap();
    assert!(
        !serde_json::to_string(&issued)
            .unwrap()
            .contains("PRIVATE KEY")
    );
    drop(pending);
    cfg.node_client().ensure().await.unwrap();
    let initial = Credentials::current(&identity_dir).unwrap().unwrap();
    assert_eq!(initial.bundle.chain.pem(), issued.node_cert_pem);
    assert_eq!(initial.identity, identity);
    cfg.join_token = None;
    let mesh = cfg.node_client().mesh_identity().await.unwrap();
    assert_ne!(mesh.bundle.key_pem(), initial.bundle.key_pem());
    assert_eq!(mesh.identity.profile, Profile::Peer);
    let peer_leaf = mesh.bundle.chain.der().unwrap();
    assert_eq!(
        zilliax::principal_uri(&peer_leaf[0], Profile::Peer).unwrap(),
        node_id.identity_uri()
    );
    assert!(zilliax::principal_uri(&peer_leaf[0], Profile::Client).is_err());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        assert_eq!(
            std::fs::metadata(identity_dir.join("current/key.pem"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
    }
    let mut previous = cfg
        .node_client()
        .watch::<nozdormu_proto::CtrlToEdgeFrame>(Revision::ZERO, &[])
        .await
        .unwrap();
    previous.receive().await.unwrap();
    let mut broken = cfg.clone();
    broken.watch_url = format!("https://{}", server.enroll_addr());
    assert!(
        previous
            .rotate(&broken.node_client(), Revision::ZERO, &[])
            .await
            .is_err()
    );
    let after_failure = Credentials::current(&identity_dir).unwrap().unwrap();
    assert_eq!(after_failure.bundle.chain.pem(), initial.bundle.chain.pem());
    assert!(hub.is_node_connected(&node_id).await);
    drop(previous);
    tokio::time::timeout(Duration::from_secs(2), async {
        while hub.is_node_connected(&node_id).await {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    hub.renew_node_cert(&node_id).await.unwrap();
    assert!(
        store
            .get_node(&node_id)
            .await
            .unwrap()
            .unwrap()
            .renewal_requested
    );
    let tls_state = Arc::new(TlsIngressState::new(Arc::new(SniCertRouter::new())).unwrap());
    let upstreams = Arc::new(UpstreamPoolManager::new());
    let waf_pool = Arc::new(WafProfilePool::new());
    let cache = Arc::new(CacheEngine::open(CacheConfig::default()).unwrap());
    let pipeline = Arc::new(
        ProxyPipeline::new(Arc::clone(&upstreams), tls_state.challenges().clone())
            .with_cache(Arc::clone(&cache))
            .with_waf_pool(Arc::clone(&waf_pool)),
    );
    let metrics = Arc::new(MetricsRegistry::new());
    let (_audit_tx, audit_rx) = mpsc::channel(16);

    let handle = EdgeAgent::start(
        cfg.clone(),
        Arc::clone(&tls_state),
        upstreams,
        pipeline,
        waf_pool,
        cache,
        metrics,
        audit_rx,
    )
    .await
    .unwrap();

    tokio::time::timeout(Duration::from_secs(6), async {
        loop {
            let current = Credentials::current(&identity_dir).unwrap().unwrap();
            if current.bundle.key_pem() != initial.bundle.key_pem()
                && handle.is_connected()
                && cfg.snapshot_enc_path().is_file()
            {
                let status = store.get_node(&node_id).await.unwrap().unwrap();
                assert_eq!(current.identity, identity);
                assert!(!status.renewal_requested);
                assert_eq!(
                    status.certificate_fingerprint,
                    Some(current.bundle.chain.info().unwrap().fingerprint)
                );
                assert!(Enrollment::resume(&identity_dir).unwrap().is_none());
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap();
    let rev = handle.applied_rev();
    let next_peer = cfg.node_client().renew_mesh().await.unwrap();
    assert_ne!(next_peer.bundle.key_pem(), mesh.bundle.key_pem());
    handle.shutdown().await;
    let dir = cfg.state_dir.join("mesh");
    let renewal = Enrollment::prepare(&dir, &mesh.identity).unwrap();
    let agent = Credentials::current(&identity_dir).unwrap().unwrap();
    let signed = ca
        .issue_mesh_peer(
            &node_id,
            &agent.bundle.chain.info().unwrap().fingerprint,
            NodeCsr {
                node_id: node_id.clone(),
                role: NodeRole::Edge,
                operation: renewal.operation().to_owned(),
                csr_pem: renewal.csr().to_owned(),
            },
        )
        .await
        .unwrap();
    renewal
        .stage(
            zilliax::Chain::from_pem(signed.node_cert_pem.clone()).unwrap(),
            &signed.cluster_ca_pem,
        )
        .unwrap();
    drop(renewal);
    server.shutdown().await;
    assert_eq!(
        cfg.node_client()
            .mesh_identity()
            .await
            .unwrap()
            .bundle
            .chain
            .pem(),
        signed.node_cert_pem
    );
    assert!(Enrollment::resume(&dir).unwrap().is_none());
    assert_eq!(
        cfg.node_client()
            .mesh_identity()
            .await
            .unwrap()
            .bundle
            .chain
            .pem(),
        signed.node_cert_pem
    );
    tls_state.shutdown();
    let key_raw = std::fs::read(cfg.resolved_snapshot_key_path()).unwrap();
    assert_eq!(key_raw.len(), 4744);
    assert_eq!(&key_raw[..8], b"NOZKEMK1");
    let enc_raw = std::fs::read(cfg.snapshot_enc_path()).unwrap();
    assert_eq!(&enc_raw[..8], b"NOZSNAP2");

    let reloaded_cipher = SnapshotCipher::load_or_generate_for_snapshot(
        &cfg.resolved_snapshot_key_path(),
        &cfg.snapshot_enc_path(),
    )
    .unwrap();
    let restored_snap = reloaded_cipher
        .load_snapshot(&cfg.snapshot_enc_path())
        .unwrap()
        .unwrap();
    assert_eq!(restored_snap.revision, rev);
}

#[tokio::test]
async fn cluster_enroll_client_rejects_classical_only_and_tls12_hub_server() {
    // Classical-only ECDSA P-256 + X25519/SECP256R1 server.
    let now = time::OffsetDateTime::now_utc();
    let ca = zilliax::Authority::generate("hub", zilliax::Algorithm::P256, now).unwrap();
    let server = ca
        .issuer
        .issue(
            &zilliax::Identity::server(["localhost", "127.0.0.1"]).unwrap(),
            now,
        )
        .unwrap();
    let ca_pem = ca.root_pem().to_owned();
    let cert_der = server.chain.der().unwrap();
    let key_der = PrivateKeyDer::from_pem_slice(server.key_pem().as_bytes()).unwrap();
    let mut classical_provider = rustls_aws_lc_rs::default_provider();
    classical_provider.kx_groups = vec![
        rustls_aws_lc_rs::kx_group::X25519,
        rustls_aws_lc_rs::kx_group::SECP256R1,
    ];
    let classical_srv_cfg = ServerConfig::builder_with_provider(Arc::new(classical_provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(cert_der.clone(), key_der.clone_key())
        .unwrap();

    let listener1 = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr1 = listener1.local_addr().unwrap();
    let acceptor1 = TlsAcceptor::from(Arc::new(classical_srv_cfg));
    tokio::spawn(async move {
        if let Ok((tcp, _)) = listener1.accept().await {
            let _ = acceptor1.accept(tcp).await;
        }
    });

    let dir = TempDir::new().unwrap();
    let mut cfg1 = AgentConfig::new(
        NodeId::new("edge-reject-1"),
        dir.path().to_path_buf(),
        format!("https://{addr1}"),
        format!("https://{addr1}"),
    );
    cfg1.join_token = Some("tok".into());
    cfg1.ctrl_ca_pem = Some(ca_pem.clone());
    let err1 = cfg1.node_client().ensure().await.unwrap_err();
    assert!(
        matches!(err1, nozdormu_node::Error::Tls(_)),
        "expected TLS error against classical-only Hub, got {err1:?}"
    );

    // 2. TLS 1.2-only Hub server.
    let tls12_provider = Arc::new(rustls_aws_lc_rs::default_provider());
    let tls12_srv_cfg = ServerConfig::builder_with_provider(tls12_provider)
        .with_protocol_versions(&[&rustls::version::TLS12])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(cert_der, key_der)
        .unwrap();

    let listener2 = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr2 = listener2.local_addr().unwrap();
    let acceptor2 = TlsAcceptor::from(Arc::new(tls12_srv_cfg));
    tokio::spawn(async move {
        if let Ok((tcp, _)) = listener2.accept().await {
            let _ = acceptor2.accept(tcp).await;
        }
    });

    let mut cfg2 = AgentConfig::new(
        NodeId::new("edge-reject-2"),
        dir.path().to_path_buf(),
        format!("https://{addr2}"),
        format!("https://{addr2}"),
    );
    cfg2.join_token = Some("tok".into());
    cfg2.ctrl_ca_pem = Some(ca_pem);
    let err2 = cfg2.node_client().ensure().await.unwrap_err();
    assert!(
        matches!(err2, nozdormu_node::Error::Tls(_)),
        "expected TLS error against TLS 1.2-only Hub, got {err2:?}"
    );
}
