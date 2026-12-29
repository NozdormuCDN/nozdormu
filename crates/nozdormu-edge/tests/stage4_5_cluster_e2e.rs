//! Stages 4 & 5 end-to-end cluster integration tests:
//! 1. Cold `JoinToken` enrollment -> mTLS WatchHub `FullSnapshot` & `DeltaBatch` -> live HTTP/HTTPS traffic,
//!    Purge, Prefetch, and `RenewNodeCert` rotation & immediate reconnect.
//! 2. Offline encrypted autonomy: stop `nozdormu-ctrl` completely, cold-boot a fresh `EdgeRuntime`
//!    from persisted `state_dir` (`snapshot.enc` + `snapshot.key`), and serve traffic immediately.
//! 3. Distributed RFC 8555 ACME loop (HTTP-01 on edge, HTTP-01 Ctrl fallback, TLS-ALPN-01 on
//!    edge HTTPS listener) -> `UpsertCert` push -> HTTPS serving newly issued ACME cert.
//! 4. Closed-loop telemetry: Prometheus `/metrics` scrape, Access Log drain flush, and OCSF
//!    `class_uid: 4002` WAF audit + `MetricsAggregate` reported to `nozdormu-ctrl-api`.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::too_many_lines,
    clippy::similar_names
)]

use std::collections::{BTreeMap, HashMap};
use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::time::Duration;

use bytes::Bytes;
use http::header::{CACHE_CONTROL, CONTENT_LENGTH, CONTENT_TYPE, HOST};
use http::{HeaderName, Method, Request, Response, StatusCode};
use http_body_util::{BodyExt as _, Empty, Full};
use hyper::body::Incoming;
use hyper::client::conn::{http1, http2};
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto;
use lers::core::TrustAnchors;
use lers::crypto::{ACME_IDENTIFIER_OID, KeyAlgorithm, tls_alpn01_digest};
use lers::proto::{
    ACME_TLS_ALPN_PROTOCOL, ChallengeType, JwkThumbprint, KeyAuthorization, SubjectId, base64url,
};
use nozdormu_ctrl_acme::{AcmeManager, AcmeManagerConfig, detect_cert_key_algorithm_from_pem};
use nozdormu_ctrl_api::dto::{MetricsSummaryResponse, WafAuditEventDto};
use nozdormu_ctrl_api::{CtrlApiConfig, CtrlApiServer, CtrlApiServerHandle};
use nozdormu_ctrl_hub::{
    ChallengeQuorumPolicy, HubServer, HubServerConfig, HubServerHandle, WatchHub, WatchHubConfig,
};
use nozdormu_ctrl_pki::{ClusterCa, ClusterCaConfig};
use nozdormu_ctrl_store::UpstreamPoolConfig;
use nozdormu_ctrl_store::{CtrlStore, EnvelopeCipher, RedbCtrlStore, sha256_bytes};
use nozdormu_edge::{
    AdminConfig, ClusterConfig, EdgeAccessLogConfig, EdgeConfig, EdgeExtensions, EdgeMode,
    EdgeRuntime, ListenersConfig, StandaloneCacheConfig,
};
use nozdormu_edge_agent::AccessLogEntry;
use nozdormu_edge_cache::X_CACHE_HEADER;
use nozdormu_edge_proxy::compute_bundle_sha256;
use nozdormu_edge_proxy::waf::mock::MockWafEngine;
use nozdormu_proto::tls::{CLASSICAL_KX_GROUPS, pqc_priority_provider};
use nozdormu_proto::{
    ApiTokenDto, ApiTokenRole, CachePolicyConfig, CompressionConfig, HealthCheckConfig,
    IpAclConfig, LbPolicy, NodeId, Revision, SecretText, SiteConfig, SiteId, SiteWafBinding,
    TenantConfig, TenantId, UpstreamEndpoint, UpstreamPoolId, WafMode, WafProfileConfig,
    WafProfileId,
};
use rcgen::{
    BasicConstraints, CertificateParams, CertificateSigningRequestParams, DnType,
    ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair, PKCS_ECDSA_P256_SHA256, PKCS_ML_DSA_44,
    PKCS_ML_DSA_65, PKCS_ML_DSA_87, PublicKeyData, SanType, SignatureAlgorithm,
};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::pem::PemObject as _;
use rustls::pki_types::{
    CertificateDer, CertificateSigningRequestDer, PrivateKeyDer, ServerName, UnixTime,
};
use rustls::{ClientConfig, DigitallySignedStruct, RootCertStore, ServerConfig, SignatureScheme};
use serde_json::{Value, json};
use tempfile::TempDir;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use tokio_rustls::{TlsAcceptor, TlsConnector};
use url::Url;
use x509_parser::certification_request::X509CertificationRequest;
use x509_parser::extensions::{GeneralName, ParsedExtension};
use x509_parser::prelude::FromDer as _;
use zeroize::Zeroizing;

type BoxBody = http_body_util::combinators::BoxBody<Bytes, Infallible>;

#[derive(Debug)]
struct AcceptAnyCert {
    classical_only_schemes: bool,
}

impl AcceptAnyCert {
    const fn new() -> Self {
        Self {
            classical_only_schemes: false,
        }
    }

    const fn classical_only() -> Self {
        Self {
            classical_only_schemes: true,
        }
    }
}

impl ServerCertVerifier for AcceptAnyCert {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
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
        let schemes = pqc_priority_provider()
            .signature_verification_algorithms
            .supported_schemes();
        if self.classical_only_schemes {
            schemes
                .into_iter()
                .filter(|s| {
                    !matches!(
                        s,
                        SignatureScheme::ML_DSA_44
                            | SignatureScheme::ML_DSA_65
                            | SignatureScheme::ML_DSA_87
                    )
                })
                .collect()
        } else {
            schemes
        }
    }
}

async fn send_h1(addr: SocketAddr, host: &str, path: &str) -> (StatusCode, http::HeaderMap, Bytes) {
    send_plain(addr, host, path, Method::GET).await
}

async fn send_plain(
    addr: SocketAddr,
    host: &str,
    path: &str,
    method: Method,
) -> (StatusCode, http::HeaderMap, Bytes) {
    let tcp = TcpStream::connect(addr).await.unwrap();
    let (mut sender, conn) = http1::handshake(TokioIo::new(tcp)).await.unwrap();
    tokio::spawn(async move {
        let _ = conn.await;
    });
    let req = Request::builder()
        .method(method)
        .uri(path)
        .header(HOST, host)
        .body(Empty::<Bytes>::new())
        .unwrap();
    let resp = sender.send_request(req).await.unwrap();
    let status = resp.status();
    let headers = resp.headers().clone();
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    (status, headers, body)
}

async fn send_https_h1(
    addr: SocketAddr,
    sni: &str,
    path: &str,
    ca_pem: Option<&str>,
) -> (
    StatusCode,
    http::HeaderMap,
    Bytes,
    Vec<CertificateDer<'static>>,
) {
    let mut cfg = if let Some(pem) = ca_pem {
        let mut roots = RootCertStore::empty();
        for cert in CertificateDer::pem_slice_iter(pem.as_bytes()) {
            roots.add(cert.unwrap()).unwrap();
        }
        ClientConfig::builder_with_provider(pqc_priority_provider())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth()
    } else {
        ClientConfig::builder_with_provider(pqc_priority_provider())
            .with_safe_default_protocol_versions()
            .unwrap()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(AcceptAnyCert::new()))
            .with_no_client_auth()
    };
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];

    let connector = TlsConnector::from(Arc::new(cfg));
    let tcp = TcpStream::connect(addr).await.unwrap();
    let server_name = ServerName::try_from(sni.to_owned()).unwrap();
    let tls = connector.connect(server_name, tcp).await.unwrap();
    let peer_certs = tls
        .get_ref()
        .1
        .peer_certificates()
        .unwrap_or(&[])
        .iter()
        .map(|c| c.clone().into_owned())
        .collect();

    let (mut sender, conn) = http1::handshake(TokioIo::new(tls)).await.unwrap();
    tokio::spawn(async move {
        let _ = conn.await;
    });

    let req = Request::builder()
        .method(Method::GET)
        .uri(path)
        .header(HOST, sni)
        .body(Empty::<Bytes>::new())
        .unwrap();
    let resp = sender.send_request(req).await.unwrap();
    let status = resp.status();
    let headers = resp.headers().clone();
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    (status, headers, body, peer_certs)
}

async fn api_get_json<T: serde::de::DeserializeOwned>(
    addr: SocketAddr,
    token: &str,
    path: &str,
) -> T {
    let tcp = TcpStream::connect(addr).await.unwrap();
    let (mut sender, conn) = http1::handshake(TokioIo::new(tcp)).await.unwrap();
    tokio::spawn(async move {
        let _ = conn.await;
    });
    let req = Request::builder()
        .method(Method::GET)
        .uri(path)
        .header(HOST, addr.to_string())
        .header("authorization", format!("Bearer {token}"))
        .body(Empty::<Bytes>::new())
        .unwrap();
    let resp = sender.send_request(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    serde_json::from_slice(&bytes).unwrap()
}

async fn api_post_json<B: serde::Serialize, T: serde::de::DeserializeOwned>(
    addr: SocketAddr,
    token: &str,
    path: &str,
    body: &B,
) -> T {
    let tcp = TcpStream::connect(addr).await.unwrap();
    let (mut sender, conn) = http1::handshake(TokioIo::new(tcp)).await.unwrap();
    tokio::spawn(async move {
        let _ = conn.await;
    });
    let payload = serde_json::to_vec(body).unwrap();
    let req = Request::builder()
        .method(Method::POST)
        .uri(path)
        .header(HOST, addr.to_string())
        .header("authorization", format!("Bearer {token}"))
        .header(CONTENT_TYPE, "application/json")
        .body(Full::new(Bytes::from(payload)))
        .unwrap();
    let resp = sender.send_request(req).await.unwrap();
    assert!(
        resp.status().is_success(),
        "API POST {path} failed with HTTP {}",
        resp.status()
    );
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    serde_json::from_slice(&bytes).unwrap()
}

async fn spawn_origin() -> (SocketAddr, Arc<AtomicUsize>) {
    let hits = Arc::new(AtomicUsize::new(0));
    let hits_srv = Arc::clone(&hits);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    tokio::spawn(async move {
        let server = auto::Builder::new(TokioExecutor::new());
        while let Ok((stream, _)) = listener.accept().await {
            let hits = Arc::clone(&hits_srv);
            let server = server.clone();
            tokio::spawn(async move {
                let svc = service_fn(move |req: Request<Incoming>| {
                    let hits = Arc::clone(&hits);
                    async move {
                        let count = hits.fetch_add(1, Ordering::SeqCst) + 1;
                        let path = req.uri().path().to_owned();
                        let body = format!("origin:{path}:{count}");
                        Ok::<_, Infallible>(
                            Response::builder()
                                .status(StatusCode::OK)
                                .header(CONTENT_TYPE, "text/plain")
                                .header(CONTENT_LENGTH, body.len())
                                .header(CACHE_CONTROL, "public, max-age=120")
                                .body(Full::new(Bytes::from(body)).map_err(|n| match n {}).boxed())
                                .unwrap(),
                        )
                    }
                });
                let _ = server.serve_connection(TokioIo::new(stream), svc).await;
            });
        }
    });

    (addr, hits)
}

struct CtrlHarness {
    _dir: TempDir,
    store: Arc<dyn CtrlStore>,
    _cipher: Arc<EnvelopeCipher>,
    ca: Arc<ClusterCa>,
    hub: WatchHub,
    _acme: Arc<AcmeManager>,
    hub_handle: HubServerHandle,
    api_handle: CtrlApiServerHandle,
    admin_token: String,
}

impl CtrlHarness {
    async fn start() -> Self {
        let dir = TempDir::new().unwrap();
        let store: Arc<dyn CtrlStore> = Arc::new(
            RedbCtrlStore::open(dir.path().join("ctrl.redb"))
                .await
                .unwrap(),
        );
        let cipher = Arc::new(EnvelopeCipher::new(1, [0x5Au8; 32]).unwrap());
        let ca = Arc::new(
            ClusterCa::load_or_init(
                Arc::clone(&store),
                Arc::clone(&cipher),
                ClusterCaConfig::default(),
            )
            .await
            .unwrap(),
        );

        let admin_token = "noz_admin_stage4_5_e2e_secret_token".to_owned();
        store
            .ensure_bootstrap_admin_token(
                ApiTokenDto {
                    id: "tok_admin".to_owned(),
                    name: "test-admin".to_owned(),
                    role: ApiTokenRole::Admin,
                    tenant_id: None,
                    created_at_ms: 1_000,
                    expires_at_ms: None,
                },
                sha256_bytes(admin_token.as_bytes()),
                1_000,
            )
            .await
            .unwrap();

        let hub = WatchHub::new(
            Arc::clone(&store),
            Arc::clone(&cipher),
            Arc::clone(&ca),
            WatchHubConfig {
                challenge_ack_timeout: Duration::from_secs(3),
                revision_poll_interval: Duration::from_millis(25),
                challenge_quorum: ChallengeQuorumPolicy::AllConnectedOrHttp01Fallback,
                ..WatchHubConfig::default()
            },
        );
        let tls_identity = ca
            .service(
                nozdormu_ctrl_pki::Service::WatchHub,
                ["localhost", "127.0.0.1"],
            )
            .await
            .unwrap();
        let hub_handle = HubServer::new(
            hub.clone(),
            HubServerConfig {
                enroll_addr: SocketAddr::from(([127, 0, 0, 1], 0)),
                mtls_addr: SocketAddr::from(([127, 0, 0, 1], 0)),
                http01_addr: Some(SocketAddr::from(([127, 0, 0, 1], 0))),
                tls_identity,
                mtls_tls_identity: None,
                provider: None,
            },
        )
        .serve()
        .await
        .unwrap();

        let acme = Arc::new(
            AcmeManager::with_reqwest_transport(hub.clone(), AcmeManagerConfig::default()).unwrap(),
        );
        let api_handle = CtrlApiServer::new(
            hub.clone(),
            Arc::clone(&acme),
            CtrlApiConfig {
                listen_addr: SocketAddr::from(([127, 0, 0, 1], 0)),
                tls: None,
                default_acme_directory_url: None,
                max_body_bytes: 1024 * 1024,
                provider: None,
            },
        )
        .serve()
        .await
        .unwrap();

        Self {
            _dir: dir,
            store,
            _cipher: cipher,
            ca,
            hub,
            _acme: acme,
            hub_handle,
            api_handle,
            admin_token,
        }
    }

    async fn shutdown(self) {
        self.api_handle.shutdown().await;
        self.hub_handle.shutdown().await;
    }
}

#[allow(clippy::too_many_arguments)]
fn cluster_edge_config(
    node_id: &str,
    state_dir: std::path::PathBuf,
    enroll_addr: SocketAddr,
    mtls_addr: SocketAddr,
    http01_fallback_addr: Option<SocketAddr>,
    join_token: Option<String>,
    ctrl_ca_pem: Option<String>,
    admin_addr: Option<SocketAddr>,
    access_log_path: Option<std::path::PathBuf>,
) -> EdgeConfig {
    EdgeConfig {
        mode: EdgeMode::Cluster,
        drain_timeout_secs: 3,
        listeners: ListenersConfig {
            http: vec![SocketAddr::from(([127, 0, 0, 1], 0))],
            https: vec![SocketAddr::from(([127, 0, 0, 1], 0))],
        },
        cache: StandaloneCacheConfig {
            enabled: true,
            ..Default::default()
        },
        cluster: Some(ClusterConfig {
            node_id: node_id.to_owned(),
            state_dir,
            enroll_url: format!("https://127.0.0.1:{}", enroll_addr.port()),
            watch_url: format!("https://127.0.0.1:{}", mtls_addr.port()),
            http01_fallback_url: http01_fallback_addr
                .map(|a| format!("http://127.0.0.1:{}", a.port())),
            join_token,
            join_token_path: None,
            ctrl_ca_pem,
            ctrl_ca_path: None,
            snapshot_key_path: None,
            heartbeat_interval_ms: 150,
            metrics_interval_ms: 150,
            waf_audit_flush_interval_ms: 100,
            reconnect_base_delay_ms: 100,
            reconnect_max_delay_ms: 500,
        }),
        admin: AdminConfig {
            listen_addr: admin_addr,
        },
        access_log: EdgeAccessLogConfig {
            enabled: access_log_path.is_some(),
            path: access_log_path,
            sink: None,
            format: None,
            channel_capacity: 1024,
            flush_interval_ms: 50,
            batch_size: 64,
        },
        ..EdgeConfig::default()
    }
}

async fn wait_until(timeout: Duration, mut cond: impl AsyncFnMut() -> bool) {
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        if cond().await {
            return;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for condition"
        );
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
}

// ---------------------------------------------------------------------------
// Test 1: Full Cluster Lifecycle (Enrollment -> Snapshot/Delta -> Purge/Prefetch
//         -> RenewNodeCert -> Offline Autonomy -> Prometheus/AccessLog/OCSF)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn cluster_enroll_sync_purge_prefetch_cert_rotation_offline_autonomy_and_telemetry() {
    let ctrl = CtrlHarness::start().await;
    let (origin_addr, origin_hits) = spawn_origin().await;

    // Seed tenant, upstream, WAF profile (blocks ?attack=sqli), and site in CtrlStore.
    ctrl.store
        .upsert_tenant(TenantConfig {
            certificates: None,
            id: TenantId::new("t1"),
            name: "Tenant One".to_owned(),
            enabled: true,
            created_at_ms: 1_000,
        })
        .await
        .unwrap();

    ctrl.store
        .upsert_upstream_pool(UpstreamPoolConfig {
            id: UpstreamPoolId::new("pool-origin"),
            tenant_id: TenantId::new("t1"),
            endpoints: vec![UpstreamEndpoint {
                addr: origin_addr.to_string(),
                weight: 1,
                tls: false,
            }],
            lb_policy: LbPolicy::P2cEwma,
            health_check: HealthCheckConfig {
                enabled: false,
                ..HealthCheckConfig::default()
            },
            origin_sni: None,
            origin_mtls: None,
            pqc_strict: false,
        })
        .await
        .unwrap();

    let waf_bundle = vec![(
        "/waf.conf".to_owned(),
        b"SecRuleEngine On\nSecRule ARGS:attack \"@streq sqli\" \"id:9001,phase:2,deny,status:403,log,auditlog,msg:'SQLi blocked'\"\n".to_vec(),
    )];
    ctrl.store
        .upsert_waf_profile(WafProfileConfig {
            id: WafProfileId::new("waf-strict"),
            tenant_id: Some(TenantId::new("t1")),
            content_sha256: compute_bundle_sha256(&waf_bundle),
            directives_bundle: waf_bundle,
        })
        .await
        .unwrap();

    ctrl.store
        .upsert_site(SiteConfig {
            automatic_https: std::collections::BTreeMap::new(),
            id: SiteId::new("site-1"),
            tenant_id: TenantId::new("t1"),
            hosts: vec!["cdn.example.com".to_owned()],
            upstream_pool: UpstreamPoolId::new("pool-origin"),
            origin_shield: None,
            cache_policy: CachePolicyConfig {
                enabled: true,
                default_ttl_secs: 120,
                ..CachePolicyConfig::default()
            },
            rules: Vec::new(),
            acl: IpAclConfig::default(),
            rate_limit: None,
            url_auth: None,
            compression: CompressionConfig::default(),
            waf: SiteWafBinding {
                profile_id: Some(WafProfileId::new("waf-strict")),
                mode: WafMode::On,
                disabled_rule_ids: Vec::new(),
                disabled_rule_ranges: Vec::new(),
                disabled_tags: Vec::new(),
            },
            h3_alt_svc: false,
        })
        .await
        .unwrap();

    // Issue single-use JoinToken and boot edge in `--mode cluster`.
    let node_id = NodeId::new("edge-cluster-01");
    let jt = ctrl
        .ca
        .issue_join_token(Some(node_id.clone()), nozdormu_proto::NodeRole::Edge, 300)
        .await
        .unwrap();

    let edge_dir = TempDir::new().unwrap();
    let state_dir = edge_dir.path().join("state");
    let access_log_path = edge_dir.path().join("logs/access.log");

    let cfg = cluster_edge_config(
        node_id.as_str(),
        state_dir.clone(),
        ctrl.hub_handle.enroll_addr(),
        ctrl.hub_handle.mtls_addr(),
        ctrl.hub_handle.http01_addr(),
        Some(jt.raw_token.expose_secret().to_owned()),
        Some(ctrl.ca.ca_cert_pem().to_owned()),
        Some(SocketAddr::from(([127, 0, 0, 1], 0))),
        Some(access_log_path.clone()),
    );

    let edge = EdgeRuntime::start_async_with_extensions(
        &cfg,
        EdgeExtensions::new().with_waf_engine(Arc::new(MockWafEngine)),
    )
    .await
    .unwrap();
    let http_addr = edge.http_addrs()[0];
    let admin_addr = edge.admin_addr().unwrap();

    // Verify 0o600 permissions on identity/current/key.pem and snapshot.key
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let key_mode = std::fs::metadata(state_dir.join("identity/current/key.pem"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(key_mode, 0o600);
        let snap_key_mode = std::fs::metadata(state_dir.join("snapshot.key"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(snap_key_mode, 0o600);
    }

    // Wait for initial FullSnapshot sync matching current store revision
    let expected_init_rev = ctrl.store.current_revision().await.unwrap();
    assert!(expected_init_rev >= Revision::new(3));
    let agent = edge.agent().unwrap();
    wait_until(Duration::from_secs(5), async || {
        agent.is_connected() && agent.applied_rev() >= expected_init_rev
    })
    .await;
    assert!(state_dir.join("snapshot.enc").is_file());

    // 1. Traffic routing + Cache MISS -> HIT
    let (s1, h1, b1) = send_h1(http_addr, "cdn.example.com", "/asset.txt").await;
    assert_eq!(s1, StatusCode::OK);
    assert_eq!(h1.get(X_CACHE_HEADER).unwrap(), "MISS");
    assert_eq!(b1.as_ref(), b"origin:/asset.txt:1");

    // Verify single-use join token was consumed and replay is rejected
    let mut replay = cfg.cluster.as_ref().unwrap().to_agent_config(None).unwrap();
    replay.state_dir = state_dir.join("replay");
    let err = replay.node_client().ensure().await.unwrap_err();
    assert!(matches!(
        err,
        nozdormu_node::Error::Rejected(http::StatusCode::UNAUTHORIZED)
    ));

    let (s2, h2, b2) = send_h1(http_addr, "cdn.example.com", "/asset.txt").await;
    assert_eq!(s2, StatusCode::OK);
    assert_eq!(h2.get(X_CACHE_HEADER).unwrap(), "HIT");
    assert_eq!(b2.as_ref(), b"origin:/asset.txt:1");
    assert_eq!(origin_hits.load(Ordering::SeqCst), 1);

    // 2. Live DeltaBatch: Purge + Prefetch via CtrlApiServer
    let _: Value = api_post_json(
        ctrl.api_handle.listen_addr(),
        &ctrl.admin_token,
        "/api/v1/purge",
        &json!({
            "site_id": "site-1",
            "kind": { "ExactUrl": "/asset.txt" },
            "mode": "Delete"
        }),
    )
    .await;
    wait_until(Duration::from_secs(3), async || {
        agent.applied_rev() > expected_init_rev
    })
    .await;

    let (s3, h3, b3) = send_h1(http_addr, "cdn.example.com", "/asset.txt").await;
    assert_eq!(s3, StatusCode::OK);
    assert_eq!(h3.get(X_CACHE_HEADER).unwrap(), "MISS");
    assert_eq!(b3.as_ref(), b"origin:/asset.txt:2");

    let _: Value = api_post_json(
        ctrl.api_handle.listen_addr(),
        &ctrl.admin_token,
        "/api/v1/prefetch",
        &json!({
            "site_id": "site-1",
            "urls": ["/warmed.js"]
        }),
    )
    .await;
    wait_until(Duration::from_secs(3), async || {
        origin_hits.load(Ordering::SeqCst) >= 3
    })
    .await;
    let hits_before_warm_get = origin_hits.load(Ordering::SeqCst);
    let (sw, hw, _) = send_h1(http_addr, "cdn.example.com", "/warmed.js").await;
    assert_eq!(sw, StatusCode::OK);
    assert_eq!(hw.get(X_CACHE_HEADER).unwrap(), "HIT");
    assert_eq!(origin_hits.load(Ordering::SeqCst), hits_before_warm_get);

    // 3. RenewNodeCert rotation -> atomic disk update + reconnect with rotated credentials
    let cert_before =
        std::fs::read_to_string(state_dir.join("identity/current/fullchain.pem")).unwrap();
    let _: Value = api_post_json(
        ctrl.api_handle.listen_addr(),
        &ctrl.admin_token,
        "/api/v1/nodes/edge-cluster-01/renew-cert",
        &json!({}),
    )
    .await;

    wait_until(Duration::from_secs(5), async || {
        std::fs::read_to_string(state_dir.join("identity/current/fullchain.pem"))
            .is_ok_and(|cur| cur != cert_before)
            && agent.is_connected()
    })
    .await;

    // Verify rotated connection still receives live DeltaBatch updates
    ctrl.store
        .upsert_site(SiteConfig {
            automatic_https: std::collections::BTreeMap::new(),
            id: SiteId::new("site-2"),
            tenant_id: TenantId::new("t1"),
            hosts: vec!["live-delta.example.com".to_owned()],
            upstream_pool: UpstreamPoolId::new("pool-origin"),
            origin_shield: None,
            cache_policy: CachePolicyConfig::default(),
            rules: Vec::new(),
            acl: IpAclConfig::default(),
            rate_limit: None,
            url_auth: None,
            compression: CompressionConfig::default(),
            waf: SiteWafBinding::default(),
            h3_alt_svc: false,
        })
        .await
        .unwrap();
    wait_until(Duration::from_secs(3), async || {
        edge.pipeline()
            .sites_snapshot()
            .resolve("live-delta.example.com")
            .is_some()
    })
    .await;

    // 4. WAF block + Prometheus /metrics + WatchHub OCSF & MetricsAggregate closed loop
    let (swaf, _, _) = send_h1(http_addr, "cdn.example.com", "/search?attack=sqli").await;
    assert_eq!(swaf, StatusCode::FORBIDDEN);

    let (status_prom, _, prom_body) = send_h1(admin_addr, "127.0.0.1", "/metrics").await;
    assert_eq!(status_prom, StatusCode::OK);
    let prom_text = String::from_utf8(prom_body.to_vec()).unwrap();
    assert!(prom_text.contains("nozdormu_edge_requests_total "));
    assert!(prom_text.contains("nozdormu_edge_cache_hits_total 2"));
    assert!(prom_text.contains("nozdormu_edge_cache_misses_total 3"));
    assert!(prom_text.contains("nozdormu_edge_waf_blocks_total 1"));
    assert!(prom_text.contains("nozdormu_edge_site_requests_total{site=\"site-1\"}"));

    // Wait for WatchHub to receive MetricsAggregate and WafAuditBatch, query via CtrlApiServer
    wait_until(Duration::from_secs(5), async || {
        let audit: Vec<WafAuditEventDto> = api_get_json(
            ctrl.api_handle.listen_addr(),
            &ctrl.admin_token,
            "/api/v1/audit/waf?site_id=site-1&limit=10",
        )
        .await;
        let summary: MetricsSummaryResponse = api_get_json(
            ctrl.api_handle.listen_addr(),
            &ctrl.admin_token,
            "/api/v1/metrics/summary?site_id=site-1",
        )
        .await;
        !audit.is_empty()
            && audit.iter().any(|ev| ev.event["class_uid"] == 4002)
            && summary
                .sites
                .first()
                .is_some_and(|s| s.waf_blocked >= 1 && s.cache_hits >= 2 && s.cache_misses >= 2)
    })
    .await;

    // Shutdown edge (Graceful Drain flushes access log!) and shutdown control plane completely.
    edge.shutdown().await;
    ctrl.shutdown().await;

    // Verify Access Log file contains all flushed JSON lines including WAF block & cache status.
    let raw_log = std::fs::read_to_string(&access_log_path).unwrap();
    let entries: Vec<AccessLogEntry> = raw_log
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert!(
        entries.len() >= 5,
        "expected >= 5 flushed access log lines, got {}",
        entries.len()
    );
    assert!(
        entries
            .iter()
            .any(|e| e.status == 403 && e.waf_action.as_deref() == Some("blocked"))
    );
    assert!(
        entries
            .iter()
            .any(|e| e.cache_status.as_deref() == Some("HIT"))
    );

    // 5. Offline Autonomy: control plane is completely stopped; boot fresh EdgeRuntime from state_dir!
    // Point enroll/watch URLs to a closed port and supply NO join_token.
    let closed_port_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let closed_addr = closed_port_listener.local_addr().unwrap();
    drop(closed_port_listener);

    let offline_cfg = cluster_edge_config(
        node_id.as_str(),
        state_dir,
        closed_addr,
        closed_addr,
        None,
        None,
        None,
        None,
        None,
    );
    let offline_edge = EdgeRuntime::start_async_with_extensions(
        &offline_cfg,
        EdgeExtensions::new().with_waf_engine(Arc::new(MockWafEngine)),
    )
    .await
    .unwrap();
    assert!(offline_edge.agent().unwrap().applied_rev() >= expected_init_rev);

    let offline_http = offline_edge.http_addrs()[0];
    let (so, ho, _) = send_h1(offline_http, "cdn.example.com", "/offline-ok").await;
    assert_eq!(so, StatusCode::OK);
    assert_eq!(ho.get(X_CACHE_HEADER).unwrap(), "MISS");

    let (so2, ho2, _) = send_h1(offline_http, "live-delta.example.com", "/delta-ok").await;
    assert_eq!(so2, StatusCode::OK);
    assert_eq!(ho2.get(X_CACHE_HEADER).unwrap(), "MISS");

    offline_edge.shutdown().await;
}

// ---------------------------------------------------------------------------
// Test 2: Distributed ACME Loop with Local RFC 8555 Mock ACME CA
//         (HTTP-01 on edge, HTTP-01 Ctrl fallback, TLS-ALPN-01 on edge TLS,
//          UpsertCert push -> HTTPS serves newly issued ACME cert)
// ---------------------------------------------------------------------------

struct MockCaState {
    base_url: String,
    ca_cert_pem: String,
    ca_key_pem: String,
    http01_target: SocketAddr,
    tls_alpn01_target: SocketAddr,
    nonce_seq: AtomicU64,
    account_thumbprint: Option<JwkThumbprint>,
    orders: HashMap<String, MockOrder>,
    authzs: HashMap<String, MockAuthz>,
    certs: HashMap<String, String>,
    next_id: u64,
}

struct MockOrder {
    status: &'static str,
    authz_ids: Vec<String>,
    cert_id: Option<String>,
}

struct MockAuthz {
    subject: String,
    status: &'static str,
    http01_token: String,
    http01_status: &'static str,
    alpn01_token: String,
    alpn01_status: &'static str,
}

struct MockAcmeServer {
    directory_url: Url,
    ca_cert_der: CertificateDer<'static>,
    shutdown_tx: watch::Sender<bool>,
    task: Option<tokio::task::JoinHandle<()>>,
}

impl MockAcmeServer {
    fn config(&self) -> AcmeManagerConfig {
        let mut config = AcmeManagerConfig {
            leaf_roots: vec![self.ca_cert_der.clone()],
            ..AcmeManagerConfig::default()
        };
        config.transport_options.trust_anchors = TrustAnchors::Only(config.leaf_roots.clone());
        config.issue_options.poll_interval = Duration::from_millis(10);
        config.issue_options.max_poll_interval = Duration::from_millis(50);
        config
    }
    async fn start(http01_target: SocketAddr, tls_alpn01_target: SocketAddr) -> Self {
        let ca_key = Zeroizing::new(KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap());
        let mut ca_params = CertificateParams::default();
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        ca_params
            .distinguished_name
            .push(DnType::CommonName, "Mock ACME Test Root CA");
        let ca_cert = ca_params.self_signed(&*ca_key).unwrap();
        let ca_cert_pem = ca_cert.pem();
        let ca_key_pem = ca_key.serialize_pem();
        let ca_cert_der = CertificateDer::from_pem_slice(ca_cert_pem.as_bytes()).unwrap();

        let issuer = Issuer::from_ca_cert_pem(&ca_cert_pem, &*ca_key).unwrap();
        let srv_key = Zeroizing::new(KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap());
        let mut srv_params =
            CertificateParams::new(vec!["localhost".to_owned(), "127.0.0.1".to_owned()]).unwrap();
        srv_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        let srv_cert = srv_params.signed_by(&*srv_key, &issuer).unwrap();

        let srv_certs = vec![CertificateDer::from_pem_slice(srv_cert.pem().as_bytes()).unwrap()];
        let srv_key_der =
            rustls::pki_types::PrivateKeyDer::from_pem_slice(srv_key.serialize_pem().as_bytes())
                .unwrap();

        let mut tls_cfg = ServerConfig::builder_with_provider(pqc_priority_provider())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(srv_certs, srv_key_der)
            .unwrap();
        tls_cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        let acceptor = TlsAcceptor::from(Arc::new(tls_cfg));

        let listener = TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], 0)))
            .await
            .unwrap();
        let addr = listener.local_addr().unwrap();
        let base_url = format!("https://127.0.0.1:{}", addr.port());

        let state = Arc::new(tokio::sync::Mutex::new(MockCaState {
            base_url: base_url.clone(),
            ca_cert_pem,
            ca_key_pem,
            http01_target,
            tls_alpn01_target,
            nonce_seq: AtomicU64::new(1),
            account_thumbprint: None,
            orders: HashMap::new(),
            authzs: HashMap::new(),
            certs: HashMap::new(),
            next_id: 1,
        }));

        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
        let task = tokio::spawn(async move {
            loop {
                tokio::select! {
                    biased;
                    changed = shutdown_rx.changed() => {
                        if changed.is_err() || *shutdown_rx.borrow() {
                            break;
                        }
                    }
                    accepted = listener.accept() => {
                        if let Ok((stream, _)) = accepted {
                            let acceptor = acceptor.clone();
                            let state = Arc::clone(&state);
                            tokio::spawn(async move {
                                if let Ok(tls) = acceptor.accept(stream).await {
                                    let io = TokioIo::new(tls);
                                    let svc = service_fn(move |req| {
                                        let state = Arc::clone(&state);
                                        async move { Ok::<_, Infallible>(handle_acme_req(state, req).await) }
                                    });
                                    let _ = auto::Builder::new(TokioExecutor::new())
                                        .serve_connection(io, svc)
                                        .await;
                                }
                            });
                        }
                    }
                }
            }
        });

        Self {
            directory_url: Url::parse(&format!("{base_url}/directory")).unwrap(),
            ca_cert_der,
            shutdown_tx,
            task: Some(task),
        }
    }

    async fn shutdown(mut self) {
        let _ = self.shutdown_tx.send(true);
        if let Some(t) = self.task.take() {
            let _ = t.await;
        }
    }
}

async fn handle_acme_req(
    state: Arc<tokio::sync::Mutex<MockCaState>>,
    req: Request<Incoming>,
) -> Response<BoxBody> {
    let method = req.method().clone();
    let path = req.uri().path().to_owned();
    let body_bytes = req.into_body().collect().await.unwrap().to_bytes();

    let (base_url, nonce) = {
        let guard = state.lock().await;
        let n = guard.nonce_seq.fetch_add(1, Ordering::Relaxed);
        (guard.base_url.clone(), format!("nonce-{n}"))
    };

    if method == Method::GET && path == "/directory" {
        return acme_json(
            StatusCode::OK,
            &nonce,
            &json!({
                "newNonce": format!("{base_url}/new-nonce"),
                "newAccount": format!("{base_url}/new-account"),
                "newOrder": format!("{base_url}/new-order"),
                "revokeCert": format!("{base_url}/revoke-cert"),
                "keyChange": format!("{base_url}/key-change"),
            }),
            None,
        );
    }

    if path == "/new-nonce" {
        let status = if method == Method::HEAD {
            StatusCode::OK
        } else {
            StatusCode::NO_CONTENT
        };
        let mut resp = Response::new(Full::new(Bytes::new()).boxed());
        *resp.status_mut() = status;
        resp.headers_mut().insert(
            HeaderName::from_static("replay-nonce"),
            nonce.parse().unwrap(),
        );
        return resp;
    }

    let jws: Value = serde_json::from_slice(&body_bytes).unwrap_or(Value::Null);
    let protected_b64 = jws.get("protected").and_then(Value::as_str).unwrap_or("");
    let protected_json: Value = base64url::decode(protected_b64)
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or(Value::Null);
    let payload_b64 = jws.get("payload").and_then(Value::as_str).unwrap_or("");
    let payload: Value = if payload_b64.is_empty() {
        Value::Null
    } else {
        base64url::decode(payload_b64)
            .ok()
            .and_then(|b| serde_json::from_slice(&b).ok())
            .unwrap_or(Value::Null)
    };

    if method == Method::POST && path == "/new-account" {
        let mut guard = state.lock().await;
        if let Some(jwk_obj) = protected_json.get("jwk").and_then(Value::as_object) {
            let kty = jwk_obj.get("kty").and_then(Value::as_str).unwrap_or("");
            let thumb_keys: &[&str] = if kty == "AKP" {
                &["alg", "kty", "pub"]
            } else {
                &["crv", "e", "kty", "n", "x", "y"]
            };
            let mut canonical = BTreeMap::new();
            for key in thumb_keys {
                if let Some(val) = jwk_obj.get(*key).and_then(Value::as_str) {
                    canonical.insert(*key, val);
                }
            }
            let canonical_bytes = serde_json::to_vec(&canonical).unwrap();
            let digest = sha256_bytes(&canonical_bytes);
            let thumb = JwkThumbprint::try_new(&base64url::encode(digest)).unwrap();
            guard.account_thumbprint = Some(thumb);
        }
        let acct_url = format!("{base_url}/acct/1");
        return acme_json(
            StatusCode::CREATED,
            &nonce,
            &json!({
                "status": "valid",
                "contact": payload.get("contact").cloned().unwrap_or_else(|| json!([])),
                "orders": format!("{base_url}/acct/1/orders"),
            }),
            Some(&acct_url),
        );
    }

    if method == Method::POST && path.starts_with("/acct/") {
        return acme_json(
            StatusCode::OK,
            &nonce,
            &json!({
                "status": "valid",
                "contact": [],
                "orders": format!("{base_url}/acct/1/orders"),
            }),
            None,
        );
    }

    if method == Method::POST && path == "/new-order" {
        let mut guard = state.lock().await;
        let order_num = guard.next_id;
        guard.next_id += 1;
        let order_id = format!("order-{order_num}");
        let mut authz_ids = Vec::new();
        let mut authz_urls = Vec::new();
        if let Some(idents) = payload.get("identifiers").and_then(Value::as_array) {
            for ident in idents {
                let subject = ident
                    .get("value")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_owned();
                let authz_num = guard.next_id;
                guard.next_id += 1;
                let authz_id = format!("authz-{authz_num}");
                authz_urls.push(format!("{base_url}/authz/{authz_id}"));
                let http_tok = format!("http_tok_{authz_num}_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa");
                let alpn_tok = format!("alpn_tok_{authz_num}_bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb");
                guard.authzs.insert(
                    authz_id.clone(),
                    MockAuthz {
                        subject,
                        status: "pending",
                        http01_token: http_tok,
                        http01_status: "pending",
                        alpn01_token: alpn_tok,
                        alpn01_status: "pending",
                    },
                );
                authz_ids.push(authz_id);
            }
        }
        guard.orders.insert(
            order_id.clone(),
            MockOrder {
                status: "pending",
                authz_ids,
                cert_id: None,
            },
        );
        let order_url = format!("{base_url}/order/{order_id}");
        return acme_json(
            StatusCode::CREATED,
            &nonce,
            &json!({
                "status": "pending",
                "identifiers": payload.get("identifiers").cloned().unwrap_or_else(|| json!([])),
                "authorizations": authz_urls,
                "finalize": format!("{base_url}/order/{order_id}/finalize"),
            }),
            Some(&order_url),
        );
    }

    if let Some(authz_id) = path.strip_prefix("/authz/") {
        let guard = state.lock().await;
        let authz = guard.authzs.get(authz_id).unwrap();
        return acme_json(
            StatusCode::OK,
            &nonce,
            &json!({
                "identifier": { "type": "dns", "value": authz.subject },
                "status": authz.status,
                "challenges": [
                    {
                        "type": "http-01",
                        "url": format!("{base_url}/chall/{authz_id}/http-01"),
                        "status": authz.http01_status,
                        "token": authz.http01_token,
                    },
                    {
                        "type": "tls-alpn-01",
                        "url": format!("{base_url}/chall/{authz_id}/tls-alpn-01"),
                        "status": authz.alpn01_status,
                        "token": authz.alpn01_token,
                    }
                ]
            }),
            None,
        );
    }

    if let Some(rest) = path.strip_prefix("/chall/")
        && let Some((authz_id, kind)) = rest.split_once('/')
    {
        let (subject, token, thumbprint, http_target, alpn_target) = {
            let guard = state.lock().await;
            let authz = guard.authzs.get(authz_id).unwrap();
            let tok = if kind == "http-01" {
                authz.http01_token.clone()
            } else {
                authz.alpn01_token.clone()
            };
            (
                authz.subject.clone(),
                tok,
                guard.account_thumbprint.clone().unwrap(),
                guard.http01_target,
                guard.tls_alpn01_target,
            )
        };

        let expected_ka = format!("{token}.{thumbprint}");
        let verified = if kind == "http-01" {
            verify_http01(http_target, &subject, &token, &expected_ka).await
        } else {
            verify_tls_alpn01(alpn_target, &subject, &expected_ka).await
        };

        let mut guard = state.lock().await;
        let authz = guard.authzs.get_mut(authz_id).unwrap();
        if verified {
            authz.status = "valid";
            if kind == "http-01" {
                authz.http01_status = "valid";
            } else {
                authz.alpn01_status = "valid";
            }
        } else {
            authz.status = "invalid";
        }
        let chall_status = if verified { "valid" } else { "invalid" };
        for order in guard.orders.values_mut() {
            if order.authz_ids.iter().any(|id| id == authz_id) {
                order.status = if verified { "ready" } else { "invalid" };
            }
        }
        return acme_json(
            StatusCode::OK,
            &nonce,
            &json!({
                "type": kind,
                "url": format!("{base_url}/chall/{authz_id}/{kind}"),
                "status": chall_status,
                "token": token,
            }),
            None,
        );
    }

    if let Some(rest) = path.strip_prefix("/order/") {
        if let Some(order_id) = rest.strip_suffix("/finalize") {
            let csr_b64 = payload.get("csr").and_then(Value::as_str).unwrap();
            let csr_der_bytes = base64url::decode(csr_b64).unwrap();

            let mut guard = state.lock().await;
            let ca_key = KeyPair::from_pem(&guard.ca_key_pem).unwrap();
            let issuer = Issuer::from_ca_cert_pem(&guard.ca_cert_pem, ca_key).unwrap();
            let fallback_subjects: Vec<String> = guard
                .orders
                .get(order_id)
                .unwrap()
                .authz_ids
                .iter()
                .filter_map(|id| guard.authzs.get(id).map(|a| a.subject.clone()))
                .collect();
            let issued_cert = sign_csr_for_mock_ca(&csr_der_bytes, &fallback_subjects, &issuer);
            let chain_pem = format!("{}\n{}", issued_cert.pem(), guard.ca_cert_pem);

            let cert_num = guard.next_id;
            guard.next_id += 1;
            let cert_id = format!("cert-{cert_num}");
            guard.certs.insert(cert_id.clone(), chain_pem);

            let order = guard.orders.get_mut(order_id).unwrap();
            order.status = "valid";
            order.cert_id = Some(cert_id.clone());
            let authz_ids = order.authz_ids.clone();
            let authz_urls: Vec<String> = authz_ids
                .iter()
                .map(|id| format!("{base_url}/authz/{id}"))
                .collect();
            let identifiers: Vec<Value> = authz_ids
                .iter()
                .filter_map(|id| guard.authzs.get(id))
                .map(|a| json!({ "type": "dns", "value": a.subject }))
                .collect();

            return acme_json(
                StatusCode::OK,
                &nonce,
                &json!({
                    "status": "valid",
                    "identifiers": identifiers,
                    "authorizations": authz_urls,
                    "finalize": format!("{base_url}/order/{order_id}/finalize"),
                    "certificate": format!("{base_url}/cert/{cert_id}"),
                }),
                None,
            );
        }

        let mut guard = state.lock().await;
        let authz_ids = guard.orders.get(rest).unwrap().authz_ids.clone();
        let all_valid = authz_ids
            .iter()
            .all(|id| guard.authzs.get(id).is_some_and(|a| a.status == "valid"));
        let order = guard.orders.get_mut(rest).unwrap();
        if order.status == "pending" && all_valid {
            order.status = "ready";
        }
        let status = order.status;
        let cert_id = order.cert_id.clone();
        let authz_urls: Vec<String> = authz_ids
            .iter()
            .map(|id| format!("{base_url}/authz/{id}"))
            .collect();
        let identifiers: Vec<Value> = authz_ids
            .iter()
            .filter_map(|id| guard.authzs.get(id))
            .map(|a| json!({ "type": "dns", "value": a.subject }))
            .collect();
        let mut body = json!({
            "status": status,
            "identifiers": identifiers,
            "authorizations": authz_urls,
            "finalize": format!("{base_url}/order/{rest}/finalize"),
        });
        if let Some(ref cid) = cert_id {
            body["certificate"] = json!(format!("{base_url}/cert/{cid}"));
        }
        return acme_json(StatusCode::OK, &nonce, &body, None);
    }

    if let Some(cert_id) = path.strip_prefix("/cert/") {
        let guard = state.lock().await;
        let pem = guard.certs.get(cert_id).unwrap().clone();
        let mut resp = Response::new(Full::new(Bytes::from(pem)).boxed());
        *resp.status_mut() = StatusCode::OK;
        resp.headers_mut().insert(
            CONTENT_TYPE,
            "application/pem-certificate-chain".parse().unwrap(),
        );
        resp.headers_mut().insert(
            HeaderName::from_static("replay-nonce"),
            nonce.parse().unwrap(),
        );
        return resp;
    }

    Response::builder()
        .status(StatusCode::NOT_FOUND)
        .body(Full::new(Bytes::from_static(b"not found")).boxed())
        .unwrap()
}

fn acme_json(
    status: StatusCode,
    nonce: &str,
    body: &Value,
    location: Option<&str>,
) -> Response<BoxBody> {
    let bytes = serde_json::to_vec(body).unwrap();
    let mut builder = Response::builder()
        .status(status)
        .header(CONTENT_TYPE, "application/json")
        .header("replay-nonce", nonce);
    if let Some(loc) = location {
        builder = builder.header("location", loc);
    }
    builder.body(Full::new(Bytes::from(bytes)).boxed()).unwrap()
}

async fn verify_http01(target: SocketAddr, host: &str, token: &str, expected_ka: &str) -> bool {
    let Ok(tcp) = TcpStream::connect(target).await else {
        return false;
    };
    let Ok((mut sender, conn)) = http1::handshake(TokioIo::new(tcp)).await else {
        return false;
    };
    tokio::spawn(async move {
        let _ = conn.await;
    });
    let req = Request::builder()
        .method(Method::GET)
        .uri(format!("/.well-known/acme-challenge/{token}"))
        .header(HOST, host)
        .body(Empty::<Bytes>::new())
        .unwrap();
    let Ok(resp) = sender.send_request(req).await else {
        return false;
    };
    if resp.status() != StatusCode::OK {
        return false;
    }
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    body.as_ref() == expected_ka.as_bytes()
}

async fn verify_tls_alpn01(target: SocketAddr, sni: &str, expected_ka: &str) -> bool {
    let mut cfg = ClientConfig::builder_with_provider(pqc_priority_provider())
        .with_safe_default_protocol_versions()
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(AcceptAnyCert::new()))
        .with_no_client_auth();
    cfg.alpn_protocols = vec![ACME_TLS_ALPN_PROTOCOL.to_vec()];
    let connector = TlsConnector::from(Arc::new(cfg));
    let Ok(tcp) = TcpStream::connect(target).await else {
        return false;
    };
    let Ok(tls) = connector
        .connect(ServerName::try_from(sni.to_owned()).unwrap(), tcp)
        .await
    else {
        return false;
    };
    if tls.get_ref().1.alpn_protocol() != Some(ACME_TLS_ALPN_PROTOCOL) {
        return false;
    }
    let Some(cert) = tls.get_ref().1.peer_certificates().and_then(|c| c.first()) else {
        return false;
    };
    let ka = KeyAuthorization::try_new(expected_ka).unwrap();
    let expected_digest = tls_alpn01_digest(&ka);
    let expected_oid = ACME_IDENTIFIER_OID
        .iter()
        .map(u64::to_string)
        .collect::<Vec<_>>()
        .join(".");
    let (_, x509) = x509_parser::parse_x509_certificate(cert.as_ref()).unwrap();
    x509.extensions().iter().any(|ext| {
        ext.oid.to_id_string() == expected_oid
            && ext.critical
            && ext.value.len() == 34
            && &ext.value[2..] == expected_digest.as_slice()
    })
}

#[tokio::test]
async fn distributed_acme_http01_ctrl_fallback_tls_alpn01_and_live_https_cert_push() {
    let ctrl = CtrlHarness::start().await;

    ctrl.store
        .upsert_tenant(TenantConfig {
            certificates: Some(nozdormu_proto::CertificatePolicy {
                domains: ["example.com".into()].into(),
                targets: None,
            }),
            id: TenantId::new("t1"),
            name: "ACME Tenant".to_owned(),
            enabled: true,
            created_at_ms: 1_000,
        })
        .await
        .unwrap();

    // Enroll and start real `nozdormu-edge` cluster node
    let node_id = NodeId::new("edge-acme-01");
    let jt = ctrl
        .ca
        .issue_join_token(Some(node_id.clone()), nozdormu_proto::NodeRole::Edge, 300)
        .await
        .unwrap();
    let edge_dir = TempDir::new().unwrap();
    let mut cfg = cluster_edge_config(
        node_id.as_str(),
        edge_dir.path().join("state"),
        ctrl.hub_handle.enroll_addr(),
        ctrl.hub_handle.mtls_addr(),
        ctrl.hub_handle.http01_addr(),
        Some(jt.raw_token.expose_secret().to_owned()),
        Some(ctrl.ca.ca_cert_pem().to_owned()),
        None,
        None,
    );
    cfg.h3_listen_addrs.push("127.0.0.1:0".parse().unwrap());
    let edge = EdgeRuntime::start_async_with_extensions(
        &cfg,
        EdgeExtensions::new().with_waf_engine(Arc::new(MockWafEngine)),
    )
    .await
    .unwrap();
    let edge_http_addr = edge.http_addrs()[0];
    let edge_https_addr = edge.https_addrs()[0];

    wait_until(Duration::from_secs(5), async || {
        edge.agent().unwrap().is_connected()
    })
    .await;

    // 1. Verify HTTP-01 Ctrl fallback directly via `nozdormu-edge` when edge lacks local lease:
    //    Put a fallback HTTP-01 challenge directly on WatchHub (without pushing to edge) and
    //    request `/.well-known/acme-challenge/<tok>` on `edge_http_addr`!
    ctrl.hub
        .broadcast_challenge_with_policy(
            "fallback-only".to_owned(),
            nozdormu_proto::ChallengeOp::UpsertHttp01 {
                subject: "fallback.example.com".to_owned(),
                token: "fallback-tok-123".to_owned(),
                key_authorization: format!("fallback-tok-123.{}", "A".repeat(43)),
                ttl_secs: 60,
            },
            ChallengeQuorumPolicy::AtLeast(0),
            Duration::from_secs(1),
        )
        .await
        .unwrap();
    // Clear local lease on edge so edge MUST use `HubHttp01FallbackClient`!
    edge.tls_state()
        .apply_challenge(
            "fallback-only",
            &nozdormu_proto::ChallengeOp::Remove {
                challenge_id: "fallback-only".to_owned(),
            },
        )
        .await
        .unwrap();
    let (fb_status, _, fb_body) = send_h1(
        edge_http_addr,
        "fallback.example.com",
        "/.well-known/acme-challenge/fallback-tok-123",
    )
    .await;
    assert_eq!(fb_status, StatusCode::OK);
    assert_eq!(
        fb_body.as_ref(),
        format!("fallback-tok-123.{}", "A".repeat(43)).as_bytes()
    );
    let (wrong, _, _) = send_h1(
        edge_http_addr,
        "wrong.example.com",
        "/.well-known/acme-challenge/fallback-tok-123",
    )
    .await;
    assert_ne!(wrong, StatusCode::OK);
    ctrl.hub.remove_challenge("fallback-only").await.unwrap();

    // 2. Start local Mock RFC 8555 ACME CA pointing HTTP-01 at edge HTTP port and TLS-ALPN-01 at
    //    edge HTTPS port!
    let mock_acme = MockAcmeServer::start(edge_http_addr, edge_https_addr).await;
    let acme = AcmeManager::with_reqwest_transport(ctrl.hub.clone(), mock_acme.config()).unwrap();

    // 2a. Issue certificate via distributed HTTP-01 through edge!
    let (origin_addr, origin_hits) = spawn_origin().await;
    ctrl.store
        .upsert_upstream_pool(UpstreamPoolConfig {
            id: UpstreamPoolId::new("pool-origin"),
            tenant_id: TenantId::new("t1"),
            endpoints: vec![UpstreamEndpoint {
                addr: origin_addr.to_string(),
                weight: 1,
                tls: false,
            }],
            lb_policy: LbPolicy::P2cEwma,
            health_check: HealthCheckConfig {
                enabled: false,
                ..HealthCheckConfig::default()
            },
            origin_sni: None,
            origin_mtls: None,
            pqc_strict: false,
        })
        .await
        .unwrap();
    let host = "private.example.com";
    let mut site = SiteConfig {
        id: SiteId::new("private"),
        tenant_id: TenantId::new("t1"),
        hosts: vec![host.into()],
        upstream_pool: UpstreamPoolId::new("pool-origin"),
        origin_shield: None,
        cache_policy: CachePolicyConfig::default(),
        rules: vec![],
        acl: IpAclConfig::default(),
        rate_limit: None,
        url_auth: None,
        compression: CompressionConfig::default(),
        waf: SiteWafBinding::default(),
        h3_alt_svc: true,
        automatic_https: BTreeMap::new(),
    };
    let plans = acme
        .plan_site(
            &mut site,
            Some(nozdormu_ctrl_acme::SiteHttps::Private),
            &mock_acme.directory_url,
        )
        .await
        .unwrap();
    let private_id = nozdormu_proto::CertId::new(&plans[0].plan.slot.name);
    let site_id = site.id.clone();
    let revision = ctrl
        .store
        .upsert_site_with_intents(site, plans)
        .await
        .unwrap();
    ctrl.hub.notify_revision();
    wait_until(Duration::from_secs(5), async || {
        edge.agent().unwrap().applied_rev() >= revision
    })
    .await;
    let (status, headers, _) = send_h1(edge_http_addr, host, "/pending").await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert!(headers.contains_key(http::header::RETRY_AFTER));
    acme.check_renewals().await;
    wait_until(Duration::from_secs(5), async || {
        ctrl.store
            .get_certificate_lifecycle(&private_id)
            .await
            .unwrap()
            .unwrap()
            .state
            .active
            .is_some()
    })
    .await;
    let (status, headers, _) = send_plain(edge_http_addr, host, "/a%2Fb?x=y", Method::POST).await;
    assert_eq!(status, StatusCode::PERMANENT_REDIRECT);
    assert_eq!(
        headers[http::header::LOCATION],
        format!("https://{host}:{}/a%2Fb?x=y", edge_https_addr.port())
    );
    assert_eq!(origin_hits.load(Ordering::Relaxed), 0);
    assert_eq!(
        send_https_h1(edge_https_addr, host, "/", None).await.0,
        StatusCode::OK
    );
    ctrl.store.delete_site(&site_id).await.unwrap();
    ctrl.hub.notify_revision();
    wait_until(Duration::from_secs(5), async || {
        edge.tls_state().sni_router().resolve_host(host).is_none()
    })
    .await;
    assert_eq!(
        send_h1(edge_http_addr, host, "/").await.0,
        StatusCode::NOT_FOUND
    );

    let issued_http = acme
        .issue_acme_certificate(
            TenantId::new("t1"),
            None,
            vec![SubjectId::try_new("http01.example.com").unwrap()],
            &mock_acme.directory_url,
            ChallengeType::Http01,
        )
        .await
        .unwrap();

    // Wait for `UpsertCert` delta to reach edge SniCertRouter, then verify HTTPS handshake!
    wait_until(Duration::from_secs(5), async || {
        edge.tls_state()
            .sni_router()
            .resolve_host("http01.example.com")
            .is_some()
    })
    .await;

    let (https_status, _, _, peer_certs) =
        send_https_h1(edge_https_addr, "http01.example.com", "/", None).await;
    // Site not added yet so 404 from pipeline, proving TLS handshake succeeded with the new cert!
    assert_eq!(https_status, StatusCode::NOT_FOUND);
    let expected_leaf_der =
        CertificateDer::from_pem_slice(issued_http.certificate.chain_pem.as_bytes()).unwrap();
    assert_eq!(peer_certs[0], expected_leaf_der);

    // 2b. Issue certificate via distributed TLS-ALPN-01 (`acme-tls/1`) directly against edge HTTPS port!
    let issued_alpn = acme
        .issue_acme_certificate(
            TenantId::new("t1"),
            None,
            vec![SubjectId::try_new("alpn01.example.com").unwrap()],
            &mock_acme.directory_url,
            ChallengeType::TlsAlpn01,
        )
        .await
        .unwrap();

    wait_until(Duration::from_secs(5), async || {
        edge.tls_state()
            .sni_router()
            .resolve_host("alpn01.example.com")
            .is_some()
    })
    .await;

    let (alpn_https_status, _, _, alpn_peer_certs) =
        send_https_h1(edge_https_addr, "alpn01.example.com", "/", None).await;
    assert_eq!(alpn_https_status, StatusCode::NOT_FOUND);
    let expected_alpn_leaf_der =
        CertificateDer::from_pem_slice(issued_alpn.certificate.chain_pem.as_bytes()).unwrap();
    assert_eq!(alpn_peer_certs[0], expected_alpn_leaf_der);

    for id in [&issued_http.certificate.id, &issued_alpn.certificate.id] {
        wait_until(Duration::from_secs(5), async || {
            ctrl.store
                .get_certificate_lifecycle(id)
                .await
                .unwrap()
                .unwrap()
                .state
                .active
                .is_some()
        })
        .await;
    }
    mock_acme.shutdown().await;
    edge.shutdown().await;
    ctrl.shutdown().await;
}

#[test]
fn cluster_toml_config_parses_and_validates_for_check_mode() {
    let raw = r#"
mode = "cluster"
drain_timeout_secs = 5

[listeners]
http = ["127.0.0.1:0"]
https = ["127.0.0.1:0"]

[cluster]
node_id = "edge-toml-01"
state_dir = "/tmp/nozdormu-test-state"
enroll_url = "https://127.0.0.1:9443"
watch_url = "https://127.0.0.1:9444"
http01_fallback_url = "http://127.0.0.1:9080"
join_token = "jt_test_secret"

[admin]
listen_addr = "127.0.0.1:9100"

[access_log]
enabled = true
path = "/tmp/nozdormu-test-access.log"
channel_capacity = 4096
flush_interval_ms = 200
batch_size = 128
"#;
    let cfg = EdgeConfig::from_toml_str(raw).unwrap();
    assert_eq!(cfg.mode, EdgeMode::Cluster);
    cfg.validate_check().unwrap();
}

struct MockSubjectPubKey {
    pub_bytes: Vec<u8>,
    alg: &'static SignatureAlgorithm,
}

impl PublicKeyData for MockSubjectPubKey {
    fn der_bytes(&self) -> &[u8] {
        &self.pub_bytes
    }

    fn algorithm(&self) -> &'static SignatureAlgorithm {
        self.alg
    }
}

fn sign_csr_for_mock_ca(
    csr_der: &[u8],
    fallback_subjects: &[String],
    issuer: &Issuer<'_, KeyPair>,
) -> rcgen::Certificate {
    let (_, csr) = X509CertificationRequest::from_der(csr_der).unwrap();
    let spki = &csr.certification_request_info.subject_pki;
    let oid = spki.algorithm.algorithm.to_id_string();

    let ml_dsa = match oid.as_str() {
        "2.16.840.1.101.3.4.3.17" => Some((&aws_lc_rs::signature::ML_DSA_44, &PKCS_ML_DSA_44)),
        "2.16.840.1.101.3.4.3.18" => Some((&aws_lc_rs::signature::ML_DSA_65, &PKCS_ML_DSA_65)),
        "2.16.840.1.101.3.4.3.19" => Some((&aws_lc_rs::signature::ML_DSA_87, &PKCS_ML_DSA_87)),
        _ => None,
    };

    if let Some((verify_alg, rcgen_alg)) = ml_dsa {
        assert_eq!(
            csr.signature_algorithm.algorithm, spki.algorithm.algorithm,
            "CSR signature OID must match SPKI OID"
        );
        let pub_bytes = spki.subject_public_key.data.as_ref().to_vec();
        let tbs = csr.certification_request_info.raw;
        let sig = csr.signature_value.data.as_ref();
        aws_lc_rs::signature::UnparsedPublicKey::new(verify_alg, &pub_bytes)
            .verify(tbs, sig)
            .expect("ML-DSA CSR signature must verify");

        let mut sans = Vec::new();
        if let Some(exts) = csr.requested_extensions() {
            for ext in exts {
                if let ParsedExtension::SubjectAlternativeName(san) = ext {
                    for gn in &san.general_names {
                        match gn {
                            GeneralName::DNSName(dns) => sans.push((*dns).to_owned()),
                            GeneralName::IPAddress(bytes) => {
                                if let Ok(octets) = <[u8; 4]>::try_from(*bytes) {
                                    sans.push(std::net::IpAddr::from(octets).to_string());
                                } else if let Ok(octets) = <[u8; 16]>::try_from(*bytes) {
                                    sans.push(std::net::IpAddr::from(octets).to_string());
                                }
                            }
                            _ => {}
                        }
                    }
                }
            }
        }
        if sans.is_empty() {
            sans = fallback_subjects.to_vec();
        }

        let mut params = CertificateParams::new(sans).unwrap();
        params.is_ca = IsCa::NoCa;
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        if let Some(first) = params.subject_alt_names.first() {
            let cn = match first {
                SanType::DnsName(d) => d.as_str().to_owned(),
                SanType::IpAddress(ip) => ip.to_string(),
                _ => "acme.test".to_owned(),
            };
            params.distinguished_name.push(DnType::CommonName, cn);
        }
        let subject_pub = MockSubjectPubKey {
            pub_bytes,
            alg: rcgen_alg,
        };
        params.signed_by(&subject_pub, issuer).unwrap()
    } else {
        let csr_params = CertificateSigningRequestParams::from_der(
            &CertificateSigningRequestDer::from(csr_der.to_vec()),
        )
        .unwrap();
        csr_params.signed_by(issuer).unwrap()
    }
}

async fn send_https_h2_with_provider(
    addr: SocketAddr,
    sni: &str,
    path: &str,
    provider: Arc<rustls::crypto::CryptoProvider>,
    classical_only_schemes: bool,
) -> (
    StatusCode,
    Vec<CertificateDer<'static>>,
    Option<rustls::NamedGroup>,
) {
    let (mut sender, certs, group) =
        open_https_h2(addr, sni, provider, classical_only_schemes).await;
    let (status, _) = get_h2(&mut sender, sni, path).await;
    (status, certs, group)
}

async fn open_https_h2(
    addr: SocketAddr,
    sni: &str,
    provider: Arc<rustls::crypto::CryptoProvider>,
    classical_only_schemes: bool,
) -> (
    http2::SendRequest<Empty<Bytes>>,
    Vec<CertificateDer<'static>>,
    Option<rustls::NamedGroup>,
) {
    let verifier = if classical_only_schemes {
        Arc::new(AcceptAnyCert::classical_only())
    } else {
        Arc::new(AcceptAnyCert::new())
    };
    let mut cfg = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth();
    cfg.alpn_protocols = vec![b"h2".to_vec()];

    let connector = TlsConnector::from(Arc::new(cfg));
    let tcp = TcpStream::connect(addr).await.unwrap();
    let server_name = ServerName::try_from(sni.to_owned()).unwrap();
    let tls = connector.connect(server_name, tcp).await.unwrap();
    let kx_group = tls
        .get_ref()
        .1
        .negotiated_key_exchange_group()
        .map(rustls::crypto::SupportedKxGroup::name);
    let peer_certs = tls
        .get_ref()
        .1
        .peer_certificates()
        .unwrap_or(&[])
        .iter()
        .map(|c| c.clone().into_owned())
        .collect();

    let (sender, conn) = http2::handshake(TokioExecutor::new(), TokioIo::new(tls))
        .await
        .unwrap();
    tokio::spawn(async move {
        let _ = conn.await;
    });
    (sender, peer_certs, kx_group)
}

async fn get_h2(
    sender: &mut http2::SendRequest<Empty<Bytes>>,
    sni: &str,
    path: &str,
) -> (StatusCode, Bytes) {
    let req = Request::builder()
        .method(Method::GET)
        .uri(path)
        .header(HOST, sni)
        .body(Empty::<Bytes>::new())
        .unwrap();
    let resp = sender.send_request(req).await.unwrap();
    let status = resp.status();
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    (status, body)
}

#[tokio::test]
async fn pqc_cluster_mtls_nozkemk1_acme_mldsa_and_dual_cert_h2_negotiation() {
    let ctrl = CtrlHarness::start().await;
    let (origin_addr, _origin_hits) = spawn_origin().await;

    // 1. Verify Cluster Root CA is ML-DSA-87 by default
    assert_eq!(
        detect_cert_key_algorithm_from_pem(ctrl.ca.ca_cert_pem()).as_deref(),
        Some("ml-dsa-87")
    );

    // 2. Seed tenant, upstream pool, and site for dual.example.com
    ctrl.store
        .upsert_tenant(TenantConfig {
            certificates: Some(nozdormu_proto::CertificatePolicy {
                domains: ["example.com".into()].into(),
                targets: None,
            }),
            id: TenantId::new("t-pqc"),
            name: "PQC Tenant".to_owned(),
            enabled: true,
            created_at_ms: 1_000,
        })
        .await
        .unwrap();
    ctrl.store
        .upsert_upstream_pool(UpstreamPoolConfig {
            id: UpstreamPoolId::new("pool-pqc"),
            tenant_id: TenantId::new("t-pqc"),
            endpoints: vec![UpstreamEndpoint {
                addr: origin_addr.to_string(),
                weight: 1,
                tls: false,
            }],
            lb_policy: LbPolicy::P2cEwma,
            health_check: HealthCheckConfig {
                enabled: false,
                ..HealthCheckConfig::default()
            },
            origin_sni: None,
            origin_mtls: None,
            pqc_strict: false,
        })
        .await
        .unwrap();
    ctrl.store
        .upsert_site(SiteConfig {
            automatic_https: std::collections::BTreeMap::new(),
            id: SiteId::new("site-dual"),
            tenant_id: TenantId::new("t-pqc"),
            hosts: vec!["dual.example.com".to_owned()],
            upstream_pool: UpstreamPoolId::new("pool-pqc"),
            origin_shield: None,
            cache_policy: CachePolicyConfig {
                enabled: true,
                default_ttl_secs: 60,
                ..CachePolicyConfig::default()
            },
            rules: Vec::new(),
            acl: IpAclConfig::default(),
            rate_limit: None,
            url_auth: None,
            compression: CompressionConfig::default(),
            waf: SiteWafBinding::default(),
            h3_alt_svc: false,
        })
        .await
        .unwrap();

    // 3. Enroll & boot real EdgeRuntime in cluster mode (mTLS = ML-DSA-65 + ML-KEM + AES-256-GCM)
    let node_id = NodeId::new("edge-pqc-01");
    let jt = ctrl
        .ca
        .issue_join_token(Some(node_id.clone()), nozdormu_proto::NodeRole::Edge, 300)
        .await
        .unwrap();
    let edge_dir = TempDir::new().unwrap();
    let state_dir = edge_dir.path().join("state");
    let cfg = cluster_edge_config(
        node_id.as_str(),
        state_dir.clone(),
        ctrl.hub_handle.enroll_addr(),
        ctrl.hub_handle.mtls_addr(),
        ctrl.hub_handle.http01_addr(),
        Some(jt.raw_token.expose_secret().to_owned()),
        Some(ctrl.ca.ca_cert_pem().to_owned()),
        None,
        None,
    );
    let edge = EdgeRuntime::start_async_with_extensions(
        &cfg,
        EdgeExtensions::new().with_waf_engine(Arc::new(MockWafEngine)),
    )
    .await
    .unwrap();
    let edge_http_addr = edge.http_addrs()[0];
    let edge_https_addr = edge.https_addrs()[0];

    let agent = edge.agent().unwrap();
    wait_until(Duration::from_secs(5), async || agent.is_connected()).await;

    // Verify enrolled node cert is ML-DSA-65 and disk snapshot uses NOZKEMK1 + NOZSNAP2
    let node_cert_pem =
        std::fs::read_to_string(state_dir.join("identity/current/fullchain.pem")).unwrap();
    assert_eq!(
        detect_cert_key_algorithm_from_pem(&node_cert_pem).as_deref(),
        Some("ml-dsa-65")
    );
    let snap_key = std::fs::read(state_dir.join("snapshot.key")).unwrap();
    assert_eq!(snap_key.len(), 4744);
    assert!(snap_key.starts_with(b"NOZKEMK1"));
    wait_until(Duration::from_secs(5), async || {
        std::fs::read(state_dir.join("snapshot.enc")).is_ok_and(|b| b.starts_with(b"NOZSNAP2"))
    })
    .await;

    // 4. Verify WatchHub mTLS port rejects a pure-classical (X25519) client even with valid ML-DSA-65 node cert
    {
        let mut roots = RootCertStore::empty();
        for c in CertificateDer::pem_slice_iter(ctrl.ca.ca_cert_pem().as_bytes()) {
            roots.add(c.unwrap()).unwrap();
        }
        let node_certs = CertificateDer::pem_slice_iter(node_cert_pem.as_bytes())
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
        let node_key_pem =
            std::fs::read_to_string(state_dir.join("identity/current/key.pem")).unwrap();
        let node_key = PrivateKeyDer::from_pem_slice(node_key_pem.as_bytes()).unwrap();
        let mut classical_provider = (*pqc_priority_provider()).clone();
        classical_provider.kx_groups = CLASSICAL_KX_GROUPS.to_vec();
        let mut cls_mtls_cfg = ClientConfig::builder_with_provider(Arc::new(classical_provider))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_root_certificates(roots)
            .with_client_auth_cert(node_certs, node_key)
            .unwrap();
        cls_mtls_cfg.alpn_protocols = vec![b"h2".to_vec()];
        let cls_connector = TlsConnector::from(Arc::new(cls_mtls_cfg));
        let tcp = TcpStream::connect(ctrl.hub_handle.mtls_addr())
            .await
            .unwrap();
        let rejected = cls_connector
            .connect(ServerName::try_from("localhost").unwrap(), tcp)
            .await;
        assert!(
            rejected.is_err(),
            "WatchHub strict PQC mTLS must reject classical-only X25519 client"
        );
    }

    // 5. Issue ML-DSA-65 cert via MockAcmeServer (AKP account) AND upload classical ECDSA cert on same domain
    let mock_acme = MockAcmeServer::start(edge_http_addr, edge_https_addr).await;
    let acme = AcmeManager::with_reqwest_transport(ctrl.hub.clone(), mock_acme.config()).unwrap();

    let issued_pqc = acme
        .issue_acme_certificate_with_options(
            TenantId::new("t-pqc"),
            Some(nozdormu_proto::CertId::new("dual-mldsa65")),
            vec![SubjectId::try_new("dual.example.com").unwrap()],
            &mock_acme.directory_url,
            ChallengeType::Http01,
            Some(KeyAlgorithm::MlDsa65),
            Some(KeyAlgorithm::MlDsa65),
        )
        .await
        .unwrap();
    assert_eq!(
        detect_cert_key_algorithm_from_pem(&issued_pqc.certificate.chain_pem).as_deref(),
        Some("ml-dsa-65")
    );
    let pqc_leaf_der =
        CertificateDer::from_pem_slice(issued_pqc.certificate.chain_pem.as_bytes()).unwrap();

    let (ecdsa_pem, ecdsa_key, ecdsa_leaf_der) =
        nozdormu_test_pki::server_leaf("dual.example.com", zilliax::Algorithm::P256);
    let uploaded_ecdsa = acme
        .upload_custom_certificate(
            TenantId::new("t-pqc"),
            Some(nozdormu_proto::CertId::new("dual-ecdsa")),
            vec!["dual.example.com".to_owned()],
            ecdsa_pem,
            SecretText::new(ecdsa_key),
        )
        .await
        .unwrap();
    assert_eq!(
        detect_cert_key_algorithm_from_pem(&uploaded_ecdsa.certificate.chain_pem).as_deref(),
        Some("ec-p256")
    );

    // Wait for both certs to synchronize onto Edge SniCertRouter
    wait_until(Duration::from_secs(5), async || {
        let router = edge.tls_state().sni_router();
        let pqc_match = router
            .resolve_with_local_ip_and_schemes(
                Some("dual.example.com"),
                None,
                &[
                    SignatureScheme::ML_DSA_65,
                    SignatureScheme::ECDSA_NISTP256_SHA256,
                ],
            )
            .is_some_and(|ck| ck.cert.first() == Some(&pqc_leaf_der));
        let cls_match = router
            .resolve_with_local_ip_and_schemes(
                Some("dual.example.com"),
                None,
                &[SignatureScheme::ECDSA_NISTP256_SHA256],
            )
            .is_some_and(|ck| ck.cert.first() == Some(&ecdsa_leaf_der));
        pqc_match && cls_match
    })
    .await;

    // 6. TCP H2 Dual-Cert Negotiation:
    //    - PQC client gets ML-DSA-65 + X25519MLKEM768
    let (pqc_status, pqc_certs, pqc_kx) = send_https_h2_with_provider(
        edge_https_addr,
        "dual.example.com",
        "/pqc-dual",
        pqc_priority_provider(),
        false,
    )
    .await;
    assert_eq!(pqc_status, StatusCode::OK);
    assert_eq!(pqc_certs.first(), Some(&pqc_leaf_der));
    assert_eq!(pqc_kx, Some(rustls::NamedGroup::X25519MLKEM768));

    //    - Classical client falls back to ECDSA + X25519
    let mut cls_provider = (*pqc_priority_provider()).clone();
    cls_provider.kx_groups = CLASSICAL_KX_GROUPS.to_vec();
    let host = "dual.example.com";
    let classical = Arc::new(cls_provider);
    let (mut old, cls_certs, cls_kx) =
        open_https_h2(edge_https_addr, host, classical.clone(), true).await;
    let (cls_status, _) = get_h2(&mut old, host, "/classical-dual").await;
    assert_eq!(cls_status, StatusCode::OK);
    assert_eq!(cls_certs.first(), Some(&ecdsa_leaf_der));
    assert!(
        cls_kx.is_some_and(|g| !g.post_quantum_secure()),
        "expected classical non-PQC KX group fallback, got {cls_kx:?}"
    );

    // Commit five site revisions; observe each through real requests, not just Agent state.
    let mut site = ctrl
        .store
        .get_site(&SiteId::new("site-dual"))
        .await
        .unwrap()
        .unwrap();
    let mut previous = "not-configured.example.test".to_owned();
    let mut revision = uploaded_ecdsa.revision;
    for version in 1..=5 {
        let alias = format!("v{version}.example.test");
        site.hosts = vec![host.to_owned(), alias.clone()];
        let next = ctrl.store.upsert_site(site.clone()).await.unwrap();
        assert!(next > revision);
        wait_until(Duration::from_secs(5), async || agent.applied_rev() == next).await;
        let path = format!("/revision-{version}");
        let (status, _, body) = send_h1(edge_http_addr, &alias, &path).await;
        assert_eq!(status, StatusCode::OK);
        assert!(body.starts_with(format!("origin:{path}:").as_bytes()));
        assert_eq!(
            send_h1(edge_http_addr, &previous, &path).await.0,
            StatusCode::NOT_FOUND
        );
        previous = alias;
        revision = next;
    }

    // Replace the same ECDSA slot. Keep the original H2 sender; it cannot reconnect.
    let (replacement, replacement_key, leaf) =
        nozdormu_test_pki::server_leaf(host, zilliax::Algorithm::P256);
    assert_ne!(leaf, ecdsa_leaf_der);
    let rotated = acme
        .upload_custom_certificate(
            TenantId::new("t-pqc"),
            Some(uploaded_ecdsa.certificate.id),
            vec![host.to_owned()],
            replacement,
            SecretText::new(replacement_key),
        )
        .await
        .unwrap();
    assert!(rotated.revision > revision);
    wait_until(Duration::from_secs(5), async || {
        agent.applied_rev() == rotated.revision
    })
    .await;
    let (mut fresh, new_certs, _) = open_https_h2(edge_https_addr, host, classical, true).await;
    assert_eq!(new_certs.first(), Some(&leaf));
    let (status, body) = get_h2(&mut old, host, "/after-rotation").await;
    assert_eq!(status, StatusCode::OK);
    assert!(body.starts_with(b"origin:/after-rotation:"));
    let (status, new_body) = get_h2(&mut fresh, host, "/after-rotation").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(new_body, body);
    drop((fresh, old));

    mock_acme.shutdown().await;
    edge.shutdown().await;
    ctrl.shutdown().await;

    // 7. Offline Autonomy from NOZKEMK1 + NOZSNAP2 without control plane
    let closed_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let closed_addr = closed_listener.local_addr().unwrap();
    drop(closed_listener);
    let offline_cfg = cluster_edge_config(
        node_id.as_str(),
        state_dir,
        closed_addr,
        closed_addr,
        None,
        None,
        None,
        None,
        None,
    );
    let offline_edge = EdgeRuntime::start_async_with_extensions(
        &offline_cfg,
        EdgeExtensions::new().with_waf_engine(Arc::new(MockWafEngine)),
    )
    .await
    .unwrap();
    let offline_https = offline_edge.https_addrs()[0];

    let (off_status, off_certs, off_kx) = send_https_h2_with_provider(
        offline_https,
        "dual.example.com",
        "/offline-pqc",
        pqc_priority_provider(),
        false,
    )
    .await;
    assert_eq!(off_status, StatusCode::OK);
    assert_eq!(off_certs.first(), Some(&pqc_leaf_der));
    assert_eq!(off_kx, Some(rustls::NamedGroup::X25519MLKEM768));

    offline_edge.shutdown().await;
}
