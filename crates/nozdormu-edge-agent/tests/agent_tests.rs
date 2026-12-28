#![allow(clippy::unwrap_used, clippy::expect_used, clippy::too_many_lines)]
//! Unit and subsystem integration tests for `nozdormu-edge-agent`.

use std::convert::Infallible;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;
use std::time::Duration;

use bytes::{Bytes, BytesMut};
use http::header::CONTENT_TYPE;
use http::{Method, Request, Response, StatusCode};
use http_body_util::{BodyExt as _, Full};
use hyper::body::{Body, Frame, Incoming};
use hyper::server::conn::{http1, http2};
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use nozdormu_edge_agent::{
    AccessLogConfig, AccessLogEntry, AccessLogWriter, AdminServerConfig, AgentConfig, AgentError,
    AgentStatus, ClusterStateApplier, EdgeAgent, EdgeTelemetrySink, MetricsRegistry,
    NodeIdentityStore, SnapshotCipher, enroll_via_https, spawn_admin_server,
};
use nozdormu_edge_cache::{CacheConfig, CacheEngine, CacheStatus};
use nozdormu_edge_proxy::{
    IngressProtocol, ProxyPipeline, ProxyTelemetry as _, RequestOutcomeKind, RequestTelemetryEvent,
};
use nozdormu_edge_tls::{SniCertRouter, TlsIngressState};
use nozdormu_edge_upstream::UpstreamPoolManager;
use nozdormu_edge_waf::WafProfilePool;
use nozdormu_proto::tls::cluster_mtls_provider;
use nozdormu_proto::{
    CachePolicyConfig, CertId, CertSource, CompressionConfig, CtrlToEdgeFrame,
    DEFAULT_MAX_FRAME_BYTES, EdgeCertificateBundle, EdgeClusterSnapshot, EdgeConfigDeltaOp,
    EdgeRevisionEvent, EdgeSiteConfig, EdgeToCtrlFrame, EdgeUpstreamPoolConfig, EnrollRequest,
    EnrollResponse, HealthCheckConfig, IpAclConfig, LbPolicy, NodeId, PurgeKind, PurgeMode,
    PurgeRequest, Revision, SecretText, SiteId, SiteWafBinding, TenantId, UpstreamEndpoint,
    UpstreamPoolId, encode_frame, try_decode_frame,
};
use rcgen::{
    BasicConstraints, CertificateParams, CertifiedKey as RcgenCertifiedKey, DistinguishedName,
    DnType, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair, KeyUsagePurpose,
    PKCS_ECDSA_P256_SHA256, PKCS_ML_DSA_65, PKCS_ML_DSA_87, SanType, generate_simple_self_signed,
    string::Ia5String,
};
use rustls::crypto::aws_lc_rs as rustls_aws_lc_rs;
use rustls::pki_types::pem::PemObject as _;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::server::WebPkiClientVerifier;
use rustls::{RootCertStore, ServerConfig};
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

#[test]
fn node_identity_store_writes_0600_private_key() {
    let dir = TempDir::new().unwrap();
    let store = NodeIdentityStore::new(dir.path().to_path_buf());
    assert!(!store.exists());
    assert!(store.load().unwrap().is_none());

    let resp = EnrollResponse {
        cluster_ca_pem: "-----BEGIN CERTIFICATE-----\nCA\n-----END CERTIFICATE-----\n".to_owned(),
        node_cert_pem: "-----BEGIN CERTIFICATE-----\nLEAF\n-----END CERTIFICATE-----\n".to_owned(),
        node_key_pem: "-----BEGIN PRIVATE KEY-----\nKEY\n-----END PRIVATE KEY-----\n".to_owned(),
    };
    let loaded = store.save_enrolled(&resp).unwrap();
    assert!(store.exists());
    assert_eq!(loaded.cluster_ca_pem, resp.cluster_ca_pem);
    assert_eq!(loaded.node_key_pem.expose_secret(), resp.node_key_pem);

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let key_mode = std::fs::metadata(store.node_key_path())
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(key_mode, 0o600);
    }

    store
        .save_rotated_cert("NEW-CERT", &SecretText::new("NEW-KEY"))
        .unwrap();
    let reloaded = store.load().unwrap().unwrap();
    assert_eq!(reloaded.node_cert_pem, "NEW-CERT");
    assert_eq!(reloaded.node_key_pem.expose_secret(), "NEW-KEY");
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
        ProxyPipeline::new(Arc::clone(&upstreams), tls_state.http01_responder().clone())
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
    tls_state.shutdown().await;
}

struct TestStreamBody {
    rx: mpsc::Receiver<Bytes>,
}

impl Body for TestStreamBody {
    type Data = Bytes;
    type Error = Infallible;

    fn poll_frame(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        match self.rx.poll_recv(cx) {
            std::task::Poll::Ready(Some(bytes)) => {
                std::task::Poll::Ready(Some(Ok(Frame::data(bytes))))
            }
            std::task::Poll::Ready(None) => std::task::Poll::Ready(None),
            std::task::Poll::Pending => std::task::Poll::Pending,
        }
    }
}

struct PqcClusterFixtures {
    ca_pem: String,
    hub_certs: Vec<CertificateDer<'static>>,
    hub_key: PrivateKeyDer<'static>,
    node_initial_cert_pem: String,
    node_initial_key_pem: String,
    node_rotated_cert_pem: String,
    node_rotated_key_pem: String,
}

fn build_pqc_cluster_fixtures(node_id: &str) -> PqcClusterFixtures {
    let ca_key = KeyPair::generate_for(&PKCS_ML_DSA_87).unwrap();
    let mut ca_params = CertificateParams::default();
    ca_params.distinguished_name = DistinguishedName::new();
    ca_params
        .distinguished_name
        .push(DnType::CommonName, "Nozdormu PQC Cluster Root CA");
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
    ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    let ca_cert = ca_params.self_signed(&ca_key).unwrap();
    let ca_pem = ca_cert.pem();
    let issuer = Issuer::new(ca_params, ca_key);

    let hub_key = KeyPair::generate_for(&PKCS_ML_DSA_65).unwrap();
    let mut hub_params = CertificateParams::new(vec!["localhost".to_owned()]).unwrap();
    hub_params
        .subject_alt_names
        .push(SanType::IpAddress(IpAddr::V4(Ipv4Addr::LOCALHOST)));
    hub_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    let hub_cert = hub_params.signed_by(&hub_key, &issuer).unwrap();
    let hub_certs = CertificateDer::pem_slice_iter(hub_cert.pem().as_bytes())
        .collect::<Result<Vec<_>, _>>()
        .unwrap();
    let hub_key_der = PrivateKeyDer::from_pem_slice(hub_key.serialize_pem().as_bytes()).unwrap();

    let uri_san = format!("urn:nozdormu:node:{node_id}");

    let node1_key = KeyPair::generate_for(&PKCS_ML_DSA_65).unwrap();
    let mut node1_params = CertificateParams::default();
    node1_params.subject_alt_names =
        vec![SanType::URI(Ia5String::try_from(uri_san.as_str()).unwrap())];
    node1_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
    let node1_cert = node1_params.signed_by(&node1_key, &issuer).unwrap();

    let node2_key = KeyPair::generate_for(&PKCS_ML_DSA_87).unwrap();
    let mut node2_params = CertificateParams::default();
    node2_params.subject_alt_names = vec![SanType::URI(Ia5String::try_from(uri_san).unwrap())];
    node2_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
    let node2_cert = node2_params.signed_by(&node2_key, &issuer).unwrap();

    PqcClusterFixtures {
        ca_pem,
        hub_certs,
        hub_key: hub_key_der,
        node_initial_cert_pem: node1_cert.pem(),
        node_initial_key_pem: node1_key.serialize_pem(),
        node_rotated_cert_pem: node2_cert.pem(),
        node_rotated_key_pem: node2_key.serialize_pem(),
    }
}

#[tokio::test]
async fn cluster_pqc_enroll_watch_snapshot_v2_and_cert_rotation_e2e() {
    let node_id = NodeId::new("edge-pqc-1");
    let fixtures = build_pqc_cluster_fixtures(node_id.as_str());

    // Verify aws_lc_rs::sign::any_supported_type accepts both ML-DSA-65 and ML-DSA-87 node keys.
    let k65 = PrivateKeyDer::from_pem_slice(fixtures.node_initial_key_pem.as_bytes()).unwrap();
    let k87 = PrivateKeyDer::from_pem_slice(fixtures.node_rotated_key_pem.as_bytes()).unwrap();
    assert!(rustls_aws_lc_rs::sign::any_supported_type(&k65).is_ok());
    assert!(rustls_aws_lc_rs::sign::any_supported_type(&k87).is_ok());

    // 1. Mock PQC Hub enroll HTTPS server (TLS 1.3 + cluster_mtls_provider + ML-DSA-65 server cert).
    let mut enroll_srv_cfg = ServerConfig::builder_with_provider(cluster_mtls_provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(fixtures.hub_certs.clone(), fixtures.hub_key.clone_key())
        .unwrap();
    enroll_srv_cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    let enroll_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let enroll_addr = enroll_listener.local_addr().unwrap();
    let enroll_acceptor = TlsAcceptor::from(Arc::new(enroll_srv_cfg));

    let enroll_resp_dto = EnrollResponse {
        cluster_ca_pem: fixtures.ca_pem.clone(),
        node_cert_pem: fixtures.node_initial_cert_pem.clone(),
        node_key_pem: fixtures.node_initial_key_pem.clone(),
    };
    let enroll_task = tokio::spawn(async move {
        let (tcp, _) = enroll_listener.accept().await.unwrap();
        let tls = enroll_acceptor.accept(tcp).await.unwrap();
        let svc = service_fn(move |req: Request<Incoming>| {
            let dto = enroll_resp_dto.clone();
            async move {
                assert_eq!(req.method(), Method::POST);
                assert_eq!(req.uri().path(), "/hub/v1/enroll");
                let body = req.into_body().collect().await.unwrap().to_bytes();
                let parsed: EnrollRequest = serde_json::from_slice(&body).unwrap();
                assert_eq!(parsed.node_id, NodeId::new("edge-pqc-1"));
                assert_eq!(parsed.join_token, "tok-pqc-123");
                let payload = serde_json::to_vec(&dto).unwrap();
                let mut resp = Response::new(Full::new(Bytes::from(payload)));
                *resp.status_mut() = StatusCode::OK;
                resp.headers_mut().insert(
                    CONTENT_TYPE,
                    http::HeaderValue::from_static("application/json"),
                );
                Ok::<_, Infallible>(resp)
            }
        });
        let _ = http1::Builder::new()
            .serve_connection(TokioIo::new(tls), svc)
            .await;
    });

    // 2. Mock PQC WatchHub H2 mTLS server (TLS 1.3 + cluster_mtls_provider + WebPkiClientVerifier).
    let mut roots = RootCertStore::empty();
    for cert in CertificateDer::pem_slice_iter(fixtures.ca_pem.as_bytes()) {
        roots.add(cert.unwrap()).unwrap();
    }
    let verifier =
        WebPkiClientVerifier::builder_with_provider(Arc::new(roots), cluster_mtls_provider())
            .build()
            .unwrap();
    let mut watch_srv_cfg = ServerConfig::builder_with_provider(cluster_mtls_provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_client_cert_verifier(verifier)
        .with_single_cert(fixtures.hub_certs, fixtures.hub_key.clone_key())
        .unwrap();
    watch_srv_cfg.alpn_protocols = vec![b"h2".to_vec()];
    let watch_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let watch_addr = watch_listener.local_addr().unwrap();
    let watch_acceptor = TlsAcceptor::from(Arc::new(watch_srv_cfg));

    let rotated_cert = fixtures.node_rotated_cert_pem.clone();
    let rotated_key = fixtures.node_rotated_key_pem.clone();
    let (hello_tx, mut hello_rx) = mpsc::channel::<(usize, Revision)>(4);

    let watch_task = tokio::spawn(async move {
        for session_idx in 0..2usize {
            let (tcp, _) = watch_listener.accept().await.unwrap();
            let tls = watch_acceptor.accept(tcp).await.unwrap();
            let (_, server_conn) = tls.get_ref();
            assert!(
                server_conn.peer_certificates().is_some(),
                "mTLS client certificate must be present on session {session_idx}"
            );

            let hello_tx = hello_tx.clone();
            let rotated_cert = rotated_cert.clone();
            let rotated_key = rotated_key.clone();

            let svc = service_fn(move |req: Request<Incoming>| {
                let hello_tx = hello_tx.clone();
                let rotated_cert = rotated_cert.clone();
                let rotated_key = rotated_key.clone();
                async move {
                    let mut in_body = req.into_body();
                    let (out_tx, out_rx) = mpsc::channel::<Bytes>(16);

                    tokio::spawn(async move {
                        let mut buf = BytesMut::new();
                        let mut seen_rev = None;
                        while let Some(Ok(frame)) = in_body.frame().await {
                            if let Ok(data) = frame.into_data() {
                                buf.extend_from_slice(&data);
                                if let Ok(Some(EdgeToCtrlFrame::Hello { last_seen_rev, .. })) =
                                    try_decode_frame::<EdgeToCtrlFrame>(
                                        &mut buf,
                                        DEFAULT_MAX_FRAME_BYTES,
                                    )
                                {
                                    seen_rev = Some(last_seen_rev);
                                    break;
                                }
                            }
                        }
                        if let Some(rev) = seen_rev {
                            let _ = hello_tx.send((session_idx, rev)).await;
                        }

                        if session_idx == 0 {
                            let snap = EdgeClusterSnapshot {
                                revision: Revision::new(42),
                                sites: Vec::new(),
                                upstreams: Vec::new(),
                                waf_profiles: Vec::new(),
                                certificates: Vec::new(),
                                purge_watermarks: Vec::new(),
                                node_auth_epoch: 1,
                            };
                            let frame1 =
                                encode_frame(&CtrlToEdgeFrame::FullSnapshot(snap)).unwrap();
                            let _ = out_tx.send(Bytes::from(frame1)).await;

                            tokio::time::sleep(Duration::from_millis(50)).await;

                            let frame2 = encode_frame(&CtrlToEdgeFrame::RenewNodeCert {
                                chain_pem: rotated_cert,
                                key_pem: SecretText::new(rotated_key),
                            })
                            .unwrap();
                            let _ = out_tx.send(Bytes::from(frame2)).await;
                        } else {
                            tokio::time::sleep(Duration::from_millis(200)).await;
                        }
                    });

                    Ok::<_, Infallible>(
                        Response::builder()
                            .header("content-type", nozdormu_proto::framing::WATCH_CONTENT_TYPE)
                            .body(TestStreamBody { rx: out_rx })
                            .unwrap(),
                    )
                }
            });

            tokio::spawn(async move {
                let _ = http2::Builder::new(TokioExecutor::new())
                    .serve_connection(TokioIo::new(tls), svc)
                    .await;
            });
        }
    });

    // 3. Start EdgeAgent against the mock PQC Hub.
    let dir = TempDir::new().unwrap();
    let mut cfg = AgentConfig::new(
        node_id,
        dir.path().to_path_buf(),
        format!("https://{enroll_addr}"),
        format!("https://{watch_addr}"),
    );
    cfg.join_token = Some("tok-pqc-123".to_owned());
    cfg.ctrl_ca_pem = Some(fixtures.ca_pem.clone());
    cfg.reconnect_base_delay = Duration::from_millis(50);

    let tls_state = Arc::new(TlsIngressState::new(Arc::new(SniCertRouter::new())).unwrap());
    let upstreams = Arc::new(UpstreamPoolManager::new());
    let waf_pool = Arc::new(WafProfilePool::new());
    let cache = Arc::new(CacheEngine::open(CacheConfig::default()).unwrap());
    let pipeline = Arc::new(
        ProxyPipeline::new(Arc::clone(&upstreams), tls_state.http01_responder().clone())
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

    let (s0, rev0) = tokio::time::timeout(Duration::from_secs(5), hello_rx.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(s0, 0);
    assert_eq!(rev0, Revision::ZERO);

    let (s1, rev1) = tokio::time::timeout(Duration::from_secs(5), hello_rx.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(s1, 1);
    assert_eq!(rev1, Revision::new(42));
    assert_eq!(handle.applied_rev(), Revision::new(42));

    handle.shutdown().await;
    let _ = enroll_task.await;
    let _ = watch_task.await;
    tls_state.shutdown().await;

    // Verify rotated ML-DSA-87 cert/key persisted and NOZKEMK1 + NOZSNAP2 are intact across restart.
    let id_store = NodeIdentityStore::new(dir.path().to_path_buf());
    let persisted_id = id_store.load().unwrap().unwrap();
    assert_eq!(persisted_id.node_cert_pem, fixtures.node_rotated_cert_pem);
    assert_eq!(
        persisted_id.node_key_pem.expose_secret(),
        fixtures.node_rotated_key_pem
    );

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
    assert_eq!(restored_snap.revision, Revision::new(42));
}

#[tokio::test]
async fn cluster_enroll_client_rejects_classical_only_and_tls12_hub_server() {
    // Classical-only ECDSA P-256 + X25519/SECP256R1 server.
    let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
    let mut params = CertificateParams::new(vec!["localhost".to_owned()]).unwrap();
    params
        .subject_alt_names
        .push(SanType::IpAddress(IpAddr::V4(Ipv4Addr::LOCALHOST)));
    let cert = params.self_signed(&key).unwrap();
    let ca_pem = cert.pem();
    let cert_der = CertificateDer::pem_slice_iter(ca_pem.as_bytes())
        .collect::<Result<Vec<_>, _>>()
        .unwrap();
    let key_der = PrivateKeyDer::from_pem_slice(key.serialize_pem().as_bytes()).unwrap();

    // 1. Classical-only TLS 1.3 KX server (no ML-KEM groups).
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
    let cfg1 = AgentConfig::new(
        NodeId::new("edge-reject-1"),
        dir.path().to_path_buf(),
        format!("https://{addr1}"),
        format!("https://{addr1}"),
    );
    let err1 = enroll_via_https(&cfg1, "tok", Some(&ca_pem))
        .await
        .unwrap_err();
    assert!(
        matches!(err1, AgentError::Tls(_)),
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

    let cfg2 = AgentConfig::new(
        NodeId::new("edge-reject-2"),
        dir.path().to_path_buf(),
        format!("https://{addr2}"),
        format!("https://{addr2}"),
    );
    let err2 = enroll_via_https(&cfg2, "tok", Some(&ca_pem))
        .await
        .unwrap_err();
    assert!(
        matches!(err2, AgentError::Tls(_)),
        "expected TLS error against TLS 1.2-only Hub, got {err2:?}"
    );
}
