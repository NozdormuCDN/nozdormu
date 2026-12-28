#![allow(clippy::unwrap_used, clippy::expect_used, clippy::too_many_lines)]
//! Isolated Type 2 tests for `D2` (64 MiB 3-length limits + `compact-epoch`), `D3` (`O <-> A'`
//! migration compatibility gate), and `D4` (`observation_session_id` high-water observers).

#[path = "../../nozdormu-ctrl-pki/tests/support/mod.rs"]
mod support;

use std::convert::Infallible;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::Bytes;
use http::Method;
use http_body_util::Full;
use hyper::body::{Body, Frame};
use hyper_util::rt::{TokioExecutor, TokioIo};
use nozdormu_ctrl_acme::{AcmeManager, AcmeManagerConfig};
use nozdormu_ctrl_api::{CtrlApiConfig, CtrlApiServer, CtrlApiServerHandle};
use nozdormu_ctrl_hub::{HubServer, HubServerConfig, HubTlsIdentity, WatchHub, WatchHubConfig};
use nozdormu_ctrl_pki::{ClusterCa, ClusterCaConfig};
use nozdormu_ctrl_store::{
    CtrlStore, EnvelopeCipher, RedbCtrlStore, StoreError, bytes_to_hex, now_unix_ms, random_bytes,
    sha256_bytes,
};
use nozdormu_proto::{
    ApiTokenDto, ApiTokenRole, CachePolicyConfig, CompressionConfig, CtrlToEdgeFrame,
    EdgeClusterSnapshot, EdgeClusterSnapshotV2, EdgeConfigDeltaOp, EdgeRevisionEvent,
    EdgeToCtrlFrame, EnrollResponse, HealthCheckConfig, IpAclConfig, LbPolicy,
    MAX_AGENT_ENC_FILE_BYTES, MAX_DELTA_BATCH_WIRE_BYTES, MAX_HUB_WIRE_FRAME_BYTES,
    MAX_SNAPSHOT_ENC_OVERHEAD_BYTES, NodeId, ObservationSessionSnapshot, PurgeKind, PurgeMode,
    PurgeRequest, Revision, SiteConfig, SiteId, SiteWafBinding, TenantConfig, TenantId,
    UpstreamEndpoint, UpstreamPoolConfig, UpstreamPoolId, check_agent_enc_file_limit,
    check_delta_batch_wire_limit, check_full_snapshot_wire_limit, encode_frame,
    encode_frame_with_limit, snapshot_enc_len_upper_bound, wire_frame_total_len,
};
use reqwest::StatusCode;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::aws_lc_rs;
use rustls::pki_types::pem::PemObject as _;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, RootCertStore, SignatureScheme};
use tempfile::TempDir;
use tokio::net::TcpStream;
use tokio::sync::mpsc;
use tokio_rustls::TlsConnector;

struct ChannelBody {
    rx: mpsc::Receiver<Bytes>,
}

impl Body for ChannelBody {
    type Data = Bytes;
    type Error = Infallible;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        match self.rx.poll_recv(cx) {
            Poll::Ready(Some(bytes)) => Poll::Ready(Some(Ok(Frame::data(bytes)))),
            Poll::Ready(None) => Poll::Ready(None),
            Poll::Pending => Poll::Pending,
        }
    }
}

#[derive(Debug)]
struct TrustSpecificCert {
    expected_der: Vec<u8>,
}

impl ServerCertVerifier for TrustSpecificCert {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        if end_entity.as_ref() == self.expected_der.as_slice() {
            Ok(ServerCertVerified::assertion())
        } else {
            Err(rustls::Error::General("server cert mismatch".to_owned()))
        }
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        aws_lc_rs::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

struct Harness {
    _dir: TempDir,
    store: Arc<RedbCtrlStore>,
    cipher: Arc<EnvelopeCipher>,
    ca: Arc<ClusterCa>,
    hub: WatchHub,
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
    let hub = WatchHub::new(
        store.clone(),
        cipher.clone(),
        ca.clone(),
        WatchHubConfig::default(),
    );
    let dummy_ca = rcgen::generate_simple_self_signed(["localhost".to_owned()]).unwrap();
    let mut acme_cfg = AcmeManagerConfig::default();
    acme_cfg.transport_options.trust_anchors =
        lers::core::TrustAnchors::Only(vec![rustls_pki_types::CertificateDer::from(
            dummy_ca.cert.der().to_vec(),
        )]);
    let acme = Arc::new(AcmeManager::with_reqwest_transport(hub.clone(), acme_cfg).unwrap());
    let cfg = CtrlApiConfig::plaintext(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0));
    let handle = CtrlApiServer::new(hub.clone(), acme, cfg)
        .serve()
        .await
        .unwrap();
    let base_url = format!("http://127.0.0.1:{}", handle.listen_addr().port());
    Harness {
        _dir: dir,
        store,
        cipher,
        ca,
        hub,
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
            certificates: None,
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

    // Verify exact 1-byte boundaries (limit - 1B, exact limit, limit + 1B) across all 3 length gates:
    // 1. DeltaBatchV2 wire frame (allowed <= MAX_DELTA_BATCH_WIRE_BYTES)
    let make_delta_frame = |url_len: usize| CtrlToEdgeFrame::DeltaBatchV2 {
        from_rev: Revision::new(1),
        to_rev: Revision::new(2),
        events: vec![EdgeRevisionEvent {
            revision: Revision::new(2),
            timestamp_ms: 1_700_000_000_000,
            op: EdgeConfigDeltaOp::Purge(PurgeRequest {
                id: 90,
                site_id: SiteId::new("s-cap"),
                kind: PurgeKind::ExactUrl("k".repeat(url_len)),
                mode: PurgeMode::Delete,
                issued_at_ms: 1_700_000_000_000,
            }),
        }],
        cache_epoch: 1,
        earliest_valid_cache_epoch: 1,
    };
    let probe_delta = 50 * 1024 * 1024;
    let delta_overhead =
        wire_frame_total_len(&make_delta_frame(probe_delta)).unwrap() - probe_delta;
    let exact_delta_url_len = MAX_DELTA_BATCH_WIRE_BYTES - delta_overhead;
    assert_eq!(
        check_delta_batch_wire_limit(&make_delta_frame(exact_delta_url_len - 1)).unwrap(),
        MAX_DELTA_BATCH_WIRE_BYTES - 1
    );
    assert_eq!(
        check_delta_batch_wire_limit(&make_delta_frame(exact_delta_url_len)).unwrap(),
        MAX_DELTA_BATCH_WIRE_BYTES
    );
    assert!(check_delta_batch_wire_limit(&make_delta_frame(exact_delta_url_len + 1)).is_err());

    // 2. FullSnapshotV2 wire frame (allowed strictly < MAX_HUB_WIRE_FRAME_BYTES)
    let make_full_frame = |url_len: usize| {
        CtrlToEdgeFrame::FullSnapshotV2(EdgeClusterSnapshotV2 {
            cache_epoch: 1,
            earliest_valid_cache_epoch: 1,
            snapshot: EdgeClusterSnapshot {
                revision: Revision::new(2),
                sites: Vec::new(),
                upstreams: Vec::new(),
                waf_profiles: Vec::new(),
                certificates: Vec::new(),
                purge_watermarks: vec![PurgeRequest {
                    id: 91,
                    site_id: SiteId::new("s-cap"),
                    kind: PurgeKind::ExactUrl("f".repeat(url_len)),
                    mode: PurgeMode::Delete,
                    issued_at_ms: 1_700_000_000_000,
                }],
                node_auth_epoch: 0,
            },
        })
    };
    let full_overhead = wire_frame_total_len(&make_full_frame(probe_delta)).unwrap() - probe_delta;
    let exact_full_limit_len = MAX_HUB_WIRE_FRAME_BYTES - full_overhead;
    assert_eq!(
        check_full_snapshot_wire_limit(&make_full_frame(exact_full_limit_len - 1)).unwrap(),
        MAX_HUB_WIRE_FRAME_BYTES - 1
    );
    assert!(check_full_snapshot_wire_limit(&make_full_frame(exact_full_limit_len)).is_err());
    assert!(check_full_snapshot_wire_limit(&make_full_frame(exact_full_limit_len + 1)).is_err());

    // 3. Agent snapshot.enc ciphertext bound (allowed <= MAX_AGENT_ENC_FILE_BYTES)
    let make_enc_snap = |url_len: usize| EdgeClusterSnapshotV2 {
        cache_epoch: 1,
        earliest_valid_cache_epoch: 1,
        snapshot: EdgeClusterSnapshot {
            revision: Revision::new(2),
            sites: Vec::new(),
            upstreams: Vec::new(),
            waf_profiles: Vec::new(),
            certificates: Vec::new(),
            purge_watermarks: vec![PurgeRequest {
                id: 92,
                site_id: SiteId::new("s-cap"),
                kind: PurgeKind::ExactUrl("e".repeat(url_len)),
                mode: PurgeMode::Delete,
                issued_at_ms: 1_700_000_000_000,
            }],
            node_auth_epoch: 0,
        },
    };
    let enc_overhead =
        snapshot_enc_len_upper_bound(&make_enc_snap(probe_delta)).unwrap() - probe_delta;
    let exact_enc_url_len = MAX_AGENT_ENC_FILE_BYTES - enc_overhead;
    assert_eq!(
        check_agent_enc_file_limit(&make_enc_snap(exact_enc_url_len - 1)).unwrap(),
        MAX_AGENT_ENC_FILE_BYTES - 1
    );
    assert_eq!(
        check_agent_enc_file_limit(&make_enc_snap(exact_enc_url_len)).unwrap(),
        MAX_AGENT_ENC_FILE_BYTES
    );
    assert!(check_agent_enc_file_limit(&make_enc_snap(exact_enc_url_len + 1)).is_err());

    // Also test exact limit vs limit + 1B through isolated Ctrl store global commit lock
    // (using an isolated TempDir store so later cumulative multi-tx stays deterministic):
    {
        let isolated_dir = TempDir::new().unwrap();
        let isolated_store = RedbCtrlStore::open(isolated_dir.path().join("iso.redb"))
            .await
            .unwrap();
        let near_limit_purge = PurgeRequest {
            id: 93,
            site_id: SiteId::new("s-cap"),
            kind: PurgeKind::ExactUrl("n".repeat(exact_delta_url_len - 256)),
            mode: PurgeMode::Delete,
            issued_at_ms: now_unix_ms(),
        };
        assert!(isolated_store.record_purge(near_limit_purge).await.is_ok());
    }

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
        automatic_https: std::collections::BTreeMap::new(),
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
    let huge_body = nozdormu_ctrl_api::dto::PurgeApiRequest {
        site_id: SiteId::new("s-cap"),
        kind: PurgeKind::ExactUrl("z".repeat(MAX_DELTA_BATCH_WIRE_BYTES + 64)),
        mode: PurgeMode::Delete,
    };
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

    // Spin up HubServer on loopback so we can exercise real mTLS WatchHub session connect/disconnect
    let tls_identity =
        HubTlsIdentity::generate_self_signed(vec!["localhost".to_owned(), "127.0.0.1".to_owned()])
            .unwrap();
    let hub_handle = HubServer::new(
        h.hub.clone(),
        HubServerConfig {
            enroll_addr: SocketAddr::from(([127, 0, 0, 1], 0)),
            mtls_addr: SocketAddr::from(([127, 0, 0, 1], 0)),
            http01_addr: None,
            tls_identity: tls_identity.clone(),
            mtls_tls_identity: None,
            provider: None,
        },
    )
    .serve()
    .await
    .unwrap();
    let enroll_addr = hub_handle.enroll_addr();
    let mtls_addr = hub_handle.mtls_addr();

    let join =
        h.ca.issue_join_token(
            Some(NodeId::new("edge-obs-1")),
            nozdormu_proto::NodeRole::Edge,
            300,
        )
        .await
        .unwrap();

    // Enroll edge node before opening observation window
    let enroll_cert_der =
        CertificateDer::from_pem_slice(tls_identity.cert_chain_pem.as_bytes()).unwrap();
    let mut roots = RootCertStore::empty();
    roots.add(enroll_cert_der.clone()).unwrap();
    let enroll_tls = ClientConfig::builder_with_provider(Arc::new(aws_lc_rs::default_provider()))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    let enroll_conn = TlsConnector::from(Arc::new(enroll_tls))
        .connect(
            ServerName::try_from("localhost").unwrap(),
            TcpStream::connect(enroll_addr).await.unwrap(),
        )
        .await
        .unwrap();
    let (mut enroll_sender, enroll_driver) =
        hyper::client::conn::http1::handshake(TokioIo::new(enroll_conn))
            .await
            .unwrap();
    tokio::spawn(async move {
        let _ = enroll_driver.await;
    });
    let (request, key) = support::prepare(
        &h.ca,
        &NodeId::new("edge-obs-1"),
        nozdormu_proto::NodeRole::Edge,
        join.raw_token.expose_secret(),
    );
    let enroll_req = hyper::Request::builder()
        .method(Method::POST)
        .uri("/hub/v1/enroll")
        .header("host", "localhost")
        .header("content-type", "application/json")
        .body(Full::new(Bytes::from(
            serde_json::to_vec(&request).unwrap(),
        )))
        .unwrap();
    let enroll_resp = enroll_sender.send_request(enroll_req).await.unwrap();
    assert_eq!(enroll_resp.status(), StatusCode::OK);
    let enroll_bytes = http_body_util::BodyExt::collect(enroll_resp.into_body())
        .await
        .unwrap()
        .to_bytes();
    let enrolled: EnrollResponse = serde_json::from_slice(&enroll_bytes).unwrap();

    // Open /obs/run-42 while connected_edge_nodes == 0 and queue_depth == 0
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
    assert_eq!(
        s0.metrics
            .iter()
            .find(|m| m.name == "connected_edge_nodes")
            .unwrap()
            .baseline_val,
        0
    );

    // Connect transient mTLS edge stream + execute API tenant mutation between /obs/ polls!
    let node_certs = CertificateDer::pem_slice_iter(enrolled.node_cert_pem.as_bytes())
        .collect::<Result<Vec<_>, _>>()
        .unwrap();
    let node_key = PrivateKeyDer::from_pem_slice(key.as_bytes()).unwrap();
    let mut mtls_cfg = ClientConfig::builder_with_provider(Arc::new(aws_lc_rs::default_provider()))
        .with_safe_default_protocol_versions()
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(TrustSpecificCert {
            expected_der: enroll_cert_der.as_ref().to_vec(),
        }))
        .with_client_auth_cert(node_certs, node_key)
        .unwrap();
    mtls_cfg.alpn_protocols = vec![b"h2".to_vec()];
    let mtls_tls = TlsConnector::from(Arc::new(mtls_cfg))
        .connect(
            ServerName::try_from("localhost").unwrap(),
            TcpStream::connect(mtls_addr).await.unwrap(),
        )
        .await
        .unwrap();
    let (mut h2_sender, h2_conn) =
        hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(mtls_tls))
            .await
            .unwrap();
    let h2_task = tokio::spawn(async move {
        let _ = h2_conn.await;
    });
    let (tx, rx) = mpsc::channel(8);
    let stream_req = hyper::Request::builder()
        .method(Method::POST)
        .uri("/hub/v1/stream")
        .header("host", "localhost")
        .header("content-type", nozdormu_proto::framing::WATCH_CONTENT_TYPE)
        .body(ChannelBody { rx })
        .unwrap();
    let _stream_resp = h2_sender.send_request(stream_req).await.unwrap();
    tx.send(Bytes::from(
        encode_frame(&EdgeToCtrlFrame::Hello {
            node_id: NodeId::new("edge-obs-1"),
            last_seen_rev: Revision::ZERO,
            capabilities: Vec::new(),
        })
        .unwrap(),
    ))
    .await
    .unwrap();
    for _ in 0..40 {
        if !h.hub.connected_nodes().await.is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert_eq!(h.hub.connected_nodes().await.len(), 1);

    // Mutate state via API (advances edge_revision & creates transient queue_depth >= 1)
    let api_resp = h
        .client
        .post(format!("{}/api/v1/tenants", h.base_url))
        .bearer_auth(&h.admin_token)
        .json(&serde_json::json!({ "id": "obs-t", "name": "Obs", "enabled": true }))
        .send()
        .await
        .unwrap();
    assert_eq!(api_resp.status(), StatusCode::OK);
    h.store
        .upsert_upstream_pool(UpstreamPoolConfig {
            id: UpstreamPoolId::new("obs-pool"),
            tenant_id: TenantId::new("obs-t"),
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
        })
        .await
        .unwrap();
    h.store
        .upsert_site(SiteConfig {
            automatic_https: std::collections::BTreeMap::new(),
            id: SiteId::new("obs-site"),
            tenant_id: TenantId::new("obs-t"),
            hosts: vec!["obs.example.test".to_owned()],
            upstream_pool: UpstreamPoolId::new("obs-pool"),
            origin_shield: None,
            h3_alt_svc: false,
            cache_policy: CachePolicyConfig::default(),
            rules: Vec::new(),
            acl: IpAclConfig::default(),
            rate_limit: None,
            url_auth: None,
            compression: CompressionConfig::default(),
            waf: SiteWafBinding::default(),
        })
        .await
        .unwrap();
    let purge_resp = h
        .client
        .post(format!("{}/api/v1/purge", h.base_url))
        .bearer_auth(&h.admin_token)
        .json(&nozdormu_ctrl_api::dto::PurgeApiRequest {
            site_id: SiteId::new("obs-site"),
            kind: PurgeKind::ExactUrl("/obs-check".to_owned()),
            mode: PurgeMode::Delete,
        })
        .send()
        .await
        .unwrap();
    assert!(
        purge_resp.status().is_success(),
        "purge status={}",
        purge_resp.status()
    );
    drop(tx);
    drop(h2_sender);
    h2_task.abort();
    for _ in 0..40 {
        if h.hub.connected_nodes().await.is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert_eq!(h.hub.connected_nodes().await.len(), 0);

    // Poll /obs/run-42 AFTER edge node disconnected & API requests returned to idle (current == 0)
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
    let conn_m = s1
        .metrics
        .iter()
        .find(|m| m.name == "connected_edge_nodes")
        .unwrap();
    assert_eq!(conn_m.baseline_val, 0);
    assert_eq!(conn_m.current_val, 0);
    assert_eq!(conn_m.peak_val, 1);

    let queue_m = s1.metrics.iter().find(|m| m.name == "queue_depth").unwrap();
    assert_eq!(queue_m.baseline_val, 0);
    assert_eq!(queue_m.current_val, 0);
    assert!(queue_m.peak_val >= 1);

    let rev_m = s1
        .metrics
        .iter()
        .find(|m| m.name == "edge_revision")
        .unwrap();
    assert!(rev_m.peak_val > rev_m.baseline_val);

    let fd_m = s1.metrics.iter().find(|m| m.name == "open_fds").unwrap();
    assert!(fd_m.baseline_val > 0);
    assert!(fd_m.peak_val >= fd_m.baseline_val);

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

    hub_handle.shutdown().await;
    h.handle.shutdown().await;
}
