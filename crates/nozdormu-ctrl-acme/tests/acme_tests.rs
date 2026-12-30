#![allow(clippy::unwrap_used, clippy::expect_used, clippy::too_many_lines)]
//! Unit and end-to-end integration tests for `nozdormu-ctrl-acme`.

use std::collections::{BTreeMap, HashMap};
use std::convert::Infallible;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::{Bytes, BytesMut};
use http::header::{CONTENT_TYPE, HeaderName, LOCATION};
use http::{Method, Request, Response, StatusCode};
use http_body_util::{BodyExt as _, Full};
use hyper::body::{Body, Frame, Incoming};
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto;
use lers::core::{TransportOptions, TrustAnchors};
use lers::crypto::{ACME_IDENTIFIER_OID, KeyAlgorithm, tls_alpn01_digest};
use lers::proto::{
    ACME_TLS_ALPN_PROTOCOL, ChallengeToken, ChallengeType, JwkThumbprint, KeyAuthorization,
    SubjectId, base64url,
};
use lers::solver::{
    AcmeResolvesServerCert, ChallengeContext, ChallengeLease, ChallengeSolver as _, CleanupReaper,
    ReaperOptions, SolverError, TlsAlpn01Solver, alpn_server_config,
};
use nozdormu_ctrl_acme::{
    AcmeError, AcmeManager, AcmeManagerConfig, ClusterHttp01Solver, ClusterTlsAlpn01Solver,
    PqcReqwestTransport, SelfHostedDns01Solver, ZoneLocator, detect_cert_key_algorithm_from_pem,
    parse_key_algorithm,
};
use nozdormu_ctrl_hub::{
    ChallengeQuorumPolicy, DnsSyncSink, HubServer, HubServerConfig, HubTlsIdentity, WatchHub,
    WatchHubConfig,
};
use nozdormu_ctrl_pki::{ClusterCa, ClusterCaConfig};
use nozdormu_ctrl_store::{
    CtrlStore, EnvelopeCipher, RedbCtrlStore, project_certificate, sha256_bytes,
};
use nozdormu_proto::tls::{CLASSICAL_KX_GROUPS, pqc_priority_provider};
use nozdormu_proto::{
    CertSource, ChallengeOp, CtrlToEdgeFrame, DEFAULT_MAX_FRAME_BYTES, Dns01ChallengeOp,
    DnsClusterSnapshot, DnsRevisionEvent, DnsZoneConfig, DnsZoneId, EdgeConfigDeltaOp,
    EdgeToCtrlFrame, GslbHealthSnapshot, NodeId, Revision, SecretText, TenantId, encode_frame,
    try_decode_frame,
};
use rcgen::{
    BasicConstraints, CertificateParams, CertificateSigningRequestParams, DnType,
    ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair, PKCS_ECDSA_P256_SHA256, PKCS_ECDSA_P384_SHA384,
    PKCS_ED25519, PKCS_ML_DSA_44, PKCS_ML_DSA_65, PKCS_ML_DSA_87, PublicKeyData, SanType,
    SignatureAlgorithm,
};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::aws_lc_rs;
use rustls::pki_types::pem::PemObject as _;
use rustls::pki_types::{
    CertificateDer, CertificateSigningRequestDer, PrivateKeyDer, ServerName, UnixTime,
};
use rustls::server::ResolvesServerCert;
use rustls::{ClientConfig, DigitallySignedStruct, ServerConfig, SignatureScheme};
use serde_json::{Value, json};
use tempfile::TempDir;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, watch};
use tokio_rustls::{TlsAcceptor, TlsConnector};
use url::Url;
use x509_parser::certification_request::X509CertificationRequest;
use x509_parser::extensions::{GeneralName, ParsedExtension};
use x509_parser::prelude::FromDer as _;
use zeroize::Zeroizing;

type BoxBody = http_body_util::combinators::BoxBody<Bytes, Infallible>;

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
            Err(rustls::Error::General(
                "unexpected server cert DER".to_owned(),
            ))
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

#[derive(Debug)]
struct AcceptAnyCert;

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
        aws_lc_rs::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

#[derive(Debug)]
struct EmptyResolver;

impl ResolvesServerCert for EmptyResolver {
    fn resolve(
        &self,
        _client_hello: rustls::server::ClientHello<'_>,
    ) -> Option<Arc<rustls::sign::CertifiedKey>> {
        None
    }
}

async fn setup_hub_env() -> (
    TempDir,
    Arc<dyn CtrlStore>,
    Arc<EnvelopeCipher>,
    Arc<ClusterCa>,
    WatchHub,
    HubTlsIdentity,
    nozdormu_ctrl_hub::HubServerHandle,
) {
    let dir = TempDir::new().unwrap();
    let store: Arc<dyn CtrlStore> = Arc::new(
        RedbCtrlStore::open(dir.path().join("acme.redb"))
            .await
            .unwrap(),
    );
    store
        .upsert_tenant(nozdormu_proto::TenantConfig {
            id: "t1".into(),
            name: "Tenant".into(),
            enabled: true,
            created_at_ms: 0,
            certificates: Some(nozdormu_proto::CertificatePolicy {
                domains: ["example.com".to_owned(), "acme.test".to_owned()].into(),
                targets: None,
            }),
        })
        .await
        .unwrap();
    let cipher = Arc::new(EnvelopeCipher::new(1, [0x77u8; 32]).unwrap());
    let ca = Arc::new(
        ClusterCa::load_or_init(
            Arc::clone(&store),
            Arc::clone(&cipher),
            ClusterCaConfig::default(),
        )
        .await
        .unwrap(),
    );
    let tls_identity = ca
        .service(
            nozdormu_ctrl_pki::Service::WatchHub,
            ["localhost", "127.0.0.1"],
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
            ..WatchHubConfig::default()
        },
    );
    let handle = HubServer::new(
        hub.clone(),
        HubServerConfig {
            enroll_addr: SocketAddr::from(([127, 0, 0, 1], 0)),
            mtls_addr: SocketAddr::from(([127, 0, 0, 1], 0)),
            http01_addr: Some(SocketAddr::from(([127, 0, 0, 1], 0))),
            tls_identity: tls_identity.clone(),
            mtls_tls_identity: None,
            provider: None,
        },
    )
    .serve()
    .await
    .unwrap();
    (dir, store, cipher, ca, hub, tls_identity, handle)
}

fn generate_leaf_pair(cn: &str, san: &str) -> (String, SecretText) {
    let key = Zeroizing::new(KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap());
    let mut params = CertificateParams::new(vec![san.to_owned()]).unwrap();
    params.distinguished_name.push(DnType::CommonName, cn);
    let cert = params.self_signed(&*key).unwrap();
    (cert.pem(), SecretText::new(key.serialize_pem()))
}

#[tokio::test]
async fn custom_pem_validation_accepts_valid_and_rejects_mismatched_key() {
    let (_dir, store, cipher, _ca, hub, _tls, handle) = setup_hub_env().await;
    let manager =
        AcmeManager::with_reqwest_transport(hub.clone(), AcmeManagerConfig::default()).unwrap();

    let (cert_a, key_a) = generate_leaf_pair("custom-a", "custom.example.com");
    let (_cert_b, key_b) = generate_leaf_pair("custom-b", "other.example.com");

    // Mismatched key must be rejected.
    let mismatch = manager
        .upload_custom_certificate(
            TenantId::new("t1"),
            None,
            vec!["custom.example.com".to_owned()],
            cert_a.clone(),
            key_b,
        )
        .await
        .unwrap_err();
    assert!(matches!(mismatch, AcmeError::Crypto(_)));

    // Invalid PEM must be rejected.
    let bad_pem = manager
        .upload_custom_certificate(
            TenantId::new("t1"),
            None,
            vec!["custom.example.com".to_owned()],
            "not-a-pem".to_owned(),
            key_a.clone(),
        )
        .await
        .unwrap_err();
    assert!(matches!(bad_pem, AcmeError::Crypto(_)));

    // Valid PEM with empty explicit subjects extracts SANs automatically.
    let uploaded = manager
        .upload_custom_certificate(
            TenantId::new("t1"),
            Some(nozdormu_proto::CertId::new("custom-1")),
            Vec::new(),
            cert_a.clone(),
            key_a.clone(),
        )
        .await
        .unwrap();
    assert_eq!(uploaded.revision, Revision::new(1));
    assert_eq!(uploaded.certificate.source, CertSource::Custom);
    assert_eq!(uploaded.certificate.subjects, vec!["custom.example.com"]);
    assert!(uploaded.certificate.not_after_unix > 0);

    let stored = store
        .get_certificate(&nozdormu_proto::CertId::new("custom-1"))
        .await
        .unwrap()
        .unwrap();
    let projected = project_certificate(&stored, &cipher).unwrap();
    assert_eq!(projected.chain_pem, cert_a);
    assert_eq!(projected.key_pem.expose_secret(), key_a.expose_secret());

    handle.shutdown().await;
}

#[tokio::test]
async fn distributed_solver_lease_release_and_drop_cleanup() {
    let (_dir, _store, _cipher, _ca, hub, _tls, handle) = setup_hub_env().await;
    let reaper = CleanupReaper::spawn(ReaperOptions::default());

    let http_solver = ClusterHttp01Solver::new(hub.clone(), reaper.clone());
    let alpn_solver = ClusterTlsAlpn01Solver::new(hub.clone(), reaper.clone());

    let signer = lers::crypto::AcmeSigner::generate(KeyAlgorithm::EcP256).unwrap();
    let subject = SubjectId::try_new("lease.example.com").unwrap();
    let token = ChallengeToken::try_new("evaGxfADs6pSRb2LAv9IZf17Dt3juxGJ-PCt92wr-oA").unwrap();
    let ctx = ChallengeContext::new(subject, token, signer.thumbprint());

    // 1. Explicit release removes fallback token.
    let lease = http_solver.present(&ctx).await.unwrap();
    assert_eq!(
        hub.lookup_http01_challenge("lease.example.com", ctx.token().as_str())
            .as_deref(),
        Some(ctx.key_authorization().as_str())
    );
    lease.release().await.unwrap();
    assert!(
        hub.lookup_http01_challenge("lease.example.com", ctx.token().as_str())
            .is_none()
    );

    // 2. Dropping lease without release triggers CleanupReaper background removal.
    let token2 = ChallengeToken::try_new("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb").unwrap();
    let ctx2 = ChallengeContext::new(
        SubjectId::try_new("drop.example.com").unwrap(),
        token2,
        signer.thumbprint(),
    );
    let lease2 = http_solver.present(&ctx2).await.unwrap();
    assert!(
        hub.lookup_http01_challenge("drop.example.com", ctx2.token().as_str())
            .is_some()
    );
    drop(lease2);
    reaper.flush().await;
    assert!(
        hub.lookup_http01_challenge("drop.example.com", ctx2.token().as_str())
            .is_none()
    );

    // 3. Wildcard rejected cleanly by both HTTP-01 and TLS-ALPN-01 solvers.
    let wildcard_ctx = ChallengeContext::new(
        SubjectId::try_new("*.wild.example.com").unwrap(),
        ctx.token().clone(),
        signer.thumbprint(),
    );
    assert!(matches!(
        http_solver.present(&wildcard_ctx).await,
        Err(SolverError::UnsupportedSubject { .. })
    ));
    assert!(matches!(
        alpn_solver.present(&wildcard_ctx).await,
        Err(SolverError::UnsupportedSubject { .. })
    ));

    // 4. TLS-ALPN-01 with 0 connected nodes returns error when quorum required.
    let strict_alpn = alpn_solver.with_quorum(ChallengeQuorumPolicy::RequireAllConnected);
    assert!(strict_alpn.present(&ctx).await.is_err());

    handle.shutdown().await;
}

// ---------------------------------------------------------------------------
// Local Stateful RFC 8555 Mock ACME CA Server (real HTTPS + real challenge checks)
// ---------------------------------------------------------------------------

struct MockCaState {
    base_url: String,
    ca_cert_pem: String,
    ca_key_pem: String,
    http01_target: SocketAddr,
    tls_alpn01_target: SocketAddr,
    nonce_seq: AtomicU64,
    accounts: HashMap<String, JwkThumbprint>,
    account_ktys: HashMap<String, String>,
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
    account_url: String,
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
    state: Arc<tokio::sync::Mutex<MockCaState>>,
    shutdown_tx: watch::Sender<bool>,
    task: Option<tokio::task::JoinHandle<()>>,
}

impl MockAcmeServer {
    async fn start(http01_target: SocketAddr, tls_alpn01_target: SocketAddr) -> Self {
        Self::start_with_provider(http01_target, tls_alpn01_target, pqc_priority_provider()).await
    }

    async fn start_classical_only(
        http01_target: SocketAddr,
        tls_alpn01_target: SocketAddr,
    ) -> Self {
        let mut provider = aws_lc_rs::default_provider();
        provider.kx_groups = CLASSICAL_KX_GROUPS.to_vec();
        Self::start_with_provider(http01_target, tls_alpn01_target, Arc::new(provider)).await
    }

    async fn start_with_provider(
        http01_target: SocketAddr,
        tls_alpn01_target: SocketAddr,
        provider: Arc<rustls::crypto::CryptoProvider>,
    ) -> Self {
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
            PrivateKeyDer::from_pem_slice(srv_key.serialize_pem().as_bytes()).unwrap();

        let mut tls_cfg = ServerConfig::builder_with_provider(provider)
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
            accounts: HashMap::new(),
            account_ktys: HashMap::new(),
            orders: HashMap::new(),
            authzs: HashMap::new(),
            certs: HashMap::new(),
            next_id: 1,
        }));

        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
        let state_bg = Arc::clone(&state);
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
                            let state = Arc::clone(&state_bg);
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
            state,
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

    // Parse flattened JWS envelope for POST endpoints.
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
        let acct_num = guard.next_id;
        guard.next_id += 1;
        let acct_url = format!("{base_url}/acct/{acct_num}");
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
            guard.accounts.insert(acct_url.clone(), thumb);
            guard.account_ktys.insert(acct_url.clone(), kty.to_owned());
        }
        return acme_json(
            StatusCode::CREATED,
            &nonce,
            &json!({
                "status": "valid",
                "contact": payload.get("contact").cloned().unwrap_or_else(|| json!([])),
                "orders": format!("{acct_url}/orders"),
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
                "orders": format!("{base_url}{path}/orders"),
            }),
            None,
        );
    }

    if method == Method::POST && path == "/new-order" {
        let mut guard = state.lock().await;
        let account_url = protected_json
            .get("kid")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned();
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
                        account_url: account_url.clone(),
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
                        "url": format!("{base_url}/chall/{authz_id}/http01"),
                        "status": authz.http01_status,
                        "token": authz.http01_token,
                    },
                    {
                        "type": "tls-alpn-01",
                        "url": format!("{base_url}/chall/{authz_id}/alpn01"),
                        "status": authz.alpn01_status,
                        "token": authz.alpn01_token,
                    }
                ]
            }),
            None,
        );
    }

    if let Some(rest) = path.strip_prefix("/chall/") {
        let (authz_id, kind) = rest.split_once('/').unwrap();
        let (subject, token, thumbprint, http01_target, tls_alpn01_target) = {
            let guard = state.lock().await;
            let authz = guard.authzs.get(authz_id).unwrap();
            let token = if kind == "http01" {
                authz.http01_token.clone()
            } else {
                authz.alpn01_token.clone()
            };
            (
                authz.subject.clone(),
                token,
                guard.accounts.get(&authz.account_url).unwrap().clone(),
                guard.http01_target,
                guard.tls_alpn01_target,
            )
        };

        let parsed_token = ChallengeToken::try_new(&token).unwrap();
        let expected_key_auth = KeyAuthorization::new(&parsed_token, &thumbprint);

        let verified = if kind == "http01" {
            verify_real_http01(http01_target, &subject, &token, expected_key_auth.as_str()).await
        } else {
            verify_real_tls_alpn01(tls_alpn01_target, &subject, &expected_key_auth).await
        };

        let mut guard = state.lock().await;
        if let Some(authz) = guard.authzs.get_mut(authz_id) {
            if verified {
                authz.status = "valid";
                if kind == "http01" {
                    authz.http01_status = "valid";
                } else {
                    authz.alpn01_status = "valid";
                }
            } else {
                authz.status = "invalid";
                if kind == "http01" {
                    authz.http01_status = "invalid";
                } else {
                    authz.alpn01_status = "invalid";
                }
            }
            let ch_status = if verified { "valid" } else { "invalid" };
            return acme_json(
                StatusCode::OK,
                &nonce,
                &json!({
                    "type": if kind == "http01" { "http-01" } else { "tls-alpn-01" },
                    "url": format!("{base_url}/chall/{authz_id}/{kind}"),
                    "status": ch_status,
                    "token": token,
                }),
                None,
            );
        }
    }

    if let Some(order_id) = path
        .strip_prefix("/order/")
        .and_then(|s| s.strip_suffix("/finalize"))
    {
        let csr_b64 = payload.get("csr").and_then(Value::as_str).unwrap();
        let csr_der = base64url::decode(csr_b64).unwrap();

        let mut guard = state.lock().await;
        let ca_key = KeyPair::from_pem(&guard.ca_key_pem).unwrap();
        let issuer = Issuer::from_ca_cert_pem(&guard.ca_cert_pem, ca_key).unwrap();
        let order_subjects: Vec<String> = guard
            .orders
            .get(order_id)
            .unwrap()
            .authz_ids
            .iter()
            .filter_map(|id| guard.authzs.get(id).map(|a| a.subject.clone()))
            .collect();
        let leaf = sign_csr_for_mock_ca(&csr_der, &order_subjects, &issuer);
        let full_chain = format!("{}{}", leaf.pem(), guard.ca_cert_pem);

        let cert_num = guard.next_id;
        guard.next_id += 1;
        let cert_id = format!("cert-{cert_num}");
        guard.certs.insert(cert_id.clone(), full_chain);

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

    if let Some(order_id) = path.strip_prefix("/order/") {
        let mut guard = state.lock().await;
        let authz_ids = guard.orders.get(order_id).unwrap().authz_ids.clone();
        let all_valid = authz_ids
            .iter()
            .all(|id| guard.authzs.get(id).is_some_and(|a| a.status == "valid"));
        let order = guard.orders.get_mut(order_id).unwrap();
        if order.status == "pending" && all_valid {
            order.status = "ready";
        }
        let status = order.status;
        let cert_url = order
            .cert_id
            .as_ref()
            .map(|cid| format!("{base_url}/cert/{cid}"));
        let authz_urls: Vec<String> = authz_ids
            .iter()
            .map(|id| format!("{base_url}/authz/{id}"))
            .collect();
        let mut obj = json!({
            "status": status,
            "identifiers": authz_ids.iter().map(|id|json!({ "type":"dns", "value": guard.authzs[id].subject })).collect::<Vec<_>>(),
            "authorizations": authz_urls,
            "finalize": format!("{base_url}/order/{order_id}/finalize"),
        });
        if let Some(cu) = cert_url {
            obj["certificate"] = Value::String(cu);
        }
        return acme_json(StatusCode::OK, &nonce, &obj, None);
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
    let mut resp = Response::new(Full::new(Bytes::from(bytes)).boxed());
    *resp.status_mut() = status;
    resp.headers_mut()
        .insert(CONTENT_TYPE, "application/json".parse().unwrap());
    resp.headers_mut().insert(
        HeaderName::from_static("replay-nonce"),
        nonce.parse().unwrap(),
    );
    if let Some(loc) = location {
        resp.headers_mut().insert(LOCATION, loc.parse().unwrap());
    }
    resp
}

async fn verify_real_http01(
    target: SocketAddr,
    host: &str,
    token: &str,
    expected_key_auth: &str,
) -> bool {
    let Ok(tcp) = TcpStream::connect(target).await else {
        return false;
    };
    let Ok((mut sender, conn)) = hyper::client::conn::http1::handshake(TokioIo::new(tcp)).await
    else {
        return false;
    };
    tokio::spawn(async move {
        let _ = conn.await;
    });
    let req = Request::builder()
        .method(Method::GET)
        .uri(format!("/.well-known/acme-challenge/{token}"))
        .header("host", host)
        .body(Full::new(Bytes::new()))
        .unwrap();
    let Ok(resp) = sender.send_request(req).await else {
        return false;
    };
    if resp.status() != StatusCode::OK {
        return false;
    }
    let Ok(body) = resp.into_body().collect().await else {
        return false;
    };
    body.to_bytes().as_ref() == expected_key_auth.as_bytes()
}

async fn verify_real_tls_alpn01(
    target: SocketAddr,
    subject: &str,
    expected_key_auth: &KeyAuthorization,
) -> bool {
    let expected_digest = tls_alpn01_digest(expected_key_auth);
    let mut cfg = ClientConfig::builder_with_provider(Arc::new(aws_lc_rs::default_provider()))
        .with_safe_default_protocol_versions()
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(AcceptAnyCert))
        .with_no_client_auth();
    cfg.alpn_protocols = vec![ACME_TLS_ALPN_PROTOCOL.to_vec()];
    let connector = TlsConnector::from(Arc::new(cfg));
    let Ok(tcp) = TcpStream::connect(target).await else {
        return false;
    };
    let Ok(sni) = ServerName::try_from(subject.to_owned()) else {
        return false;
    };
    let Ok(tls) = connector.connect(sni, tcp).await else {
        return false;
    };
    let (_, conn) = tls.get_ref();
    if conn.alpn_protocol() != Some(ACME_TLS_ALPN_PROTOCOL) {
        return false;
    }
    let Some(leaf) = conn.peer_certificates().and_then(|c| c.first()) else {
        return false;
    };
    let Ok((_, x509)) = x509_parser::parse_x509_certificate(leaf.as_ref()) else {
        return false;
    };
    for ext in x509.extensions() {
        if ext.oid.to_id_string()
            == ACME_IDENTIFIER_OID
                .iter()
                .map(u64::to_string)
                .collect::<Vec<_>>()
                .join(".")
        {
            // DER OCTET STRING of 32 bytes: [0x04, 0x20, <32 bytes>]
            if ext.value.len() == 34 && ext.value[0] == 0x04 && ext.value[1] == 0x20 {
                return &ext.value[2..] == expected_digest.as_slice();
            }
        }
    }
    false
}

#[tokio::test]
async fn e2e_acme_issuance_http01_and_tls_alpn01_with_watchhub_edge() {
    let (_dir, store, cipher, ca, hub, tls_identity, handle) = setup_hub_env().await;

    // Enroll edge node & start simulated edge TLS-ALPN-01 responder + WatchHub H2 stream.
    let node_id = NodeId::new("edge-acme-01");
    let jt = ca
        .issue_join_token(Some(node_id.clone()), nozdormu_proto::NodeRole::Edge, 300)
        .await
        .unwrap();
    let (request, enrolled_key) = nozdormu_test_pki::enrollment(
        ca.node_algorithm(),
        &node_id,
        nozdormu_proto::NodeRole::Edge,
        jt.raw_token.expose_secret(),
    );
    let enrolled = ca.enroll_node(request).await.unwrap();

    let reaper = CleanupReaper::spawn(ReaperOptions::default());
    let acme_resolver = Arc::new(AcmeResolvesServerCert::new(Arc::new(EmptyResolver)));
    let edge_alpn_solver = TlsAlpn01Solver::new(&acme_resolver, reaper.clone());
    let edge_tls_cfg = Arc::new(alpn_server_config(acme_resolver, &[b"h2", b"http/1.1"]).unwrap());
    let edge_tls_listener = TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], 0)))
        .await
        .unwrap();
    let edge_alpn_addr = edge_tls_listener.local_addr().unwrap();

    let (edge_shutdown_tx, mut edge_shutdown_rx) = watch::channel(false);
    let edge_acceptor = TlsAcceptor::from(edge_tls_cfg);
    let edge_tls_task = tokio::spawn(async move {
        loop {
            tokio::select! {
                biased;
                _ = edge_shutdown_rx.changed() => break,
                accepted = edge_tls_listener.accept() => {
                    if let Ok((stream, _)) = accepted {
                        let acceptor = edge_acceptor.clone();
                        tokio::spawn(async move {
                            let _ = acceptor.accept(stream).await;
                        });
                    }
                }
            }
        }
    });

    // Connect edge node over mTLS H2 WatchHub stream.
    let hub_cert_der =
        CertificateDer::from_pem_slice(tls_identity.cert_chain_pem.as_bytes()).unwrap();
    let node_certs = CertificateDer::pem_slice_iter(enrolled.node_cert_pem.as_bytes())
        .collect::<Result<Vec<_>, _>>()
        .unwrap();
    let node_key = PrivateKeyDer::from_pem_slice(enrolled_key.as_bytes()).unwrap();
    let mut client_tls =
        ClientConfig::builder_with_provider(Arc::new(aws_lc_rs::default_provider()))
            .with_safe_default_protocol_versions()
            .unwrap()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(TrustSpecificCert {
                expected_der: hub_cert_der.as_ref().to_vec(),
            }))
            .with_client_auth_cert(node_certs, node_key)
            .unwrap();
    client_tls.alpn_protocols = vec![b"h2".to_vec()];
    let connector = TlsConnector::from(Arc::new(client_tls));
    let tcp = TcpStream::connect(handle.mtls_addr()).await.unwrap();
    let tls = connector
        .connect(ServerName::try_from("localhost").unwrap(), tcp)
        .await
        .unwrap();
    let (mut h2_sender, h2_conn) =
        hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(tls))
            .await
            .unwrap();
    tokio::spawn(async move {
        let _ = h2_conn.await;
    });

    let (raw_tx, raw_rx) = mpsc::channel::<Bytes>(64);
    let (frame_tx, mut frame_rx) = mpsc::channel::<EdgeToCtrlFrame>(64);
    tokio::spawn(async move {
        while let Some(frame) = frame_rx.recv().await {
            let encoded = encode_frame(&frame).unwrap();
            if raw_tx.send(Bytes::from(encoded)).await.is_err() {
                break;
            }
        }
    });
    let req = Request::builder()
        .method(Method::POST)
        .uri("/hub/v1/stream")
        .header("host", "localhost")
        .header("content-type", nozdormu_proto::framing::WATCH_CONTENT_TYPE)
        .body(ChannelBody { rx: raw_rx })
        .unwrap();
    let resp = h2_sender.send_request(req).await.unwrap();
    let mut resp_body = resp.into_body();

    frame_tx
        .send(EdgeToCtrlFrame::Hello {
            node_id: node_id.clone(),
            last_seen_rev: Revision::ZERO,
            capabilities: vec!["tls-alpn-01".to_owned()],
        })
        .await
        .unwrap();

    // Channel to observe UpsertCert delta events received on the edge!
    let (upsert_cert_tx, mut upsert_cert_rx) = mpsc::unbounded_channel();
    let edge_agent_task = tokio::spawn(async move {
        let mut buf = BytesMut::new();
        let mut leases: HashMap<String, ChallengeLease> = HashMap::new();
        loop {
            while let Some(frame) =
                try_decode_frame::<CtrlToEdgeFrame>(&mut buf, DEFAULT_MAX_FRAME_BYTES).unwrap()
            {
                match frame {
                    CtrlToEdgeFrame::ChallengeCommand { challenge_id, op } => match op {
                        ChallengeOp::UpsertHttp01 { .. } => {
                            let _ = frame_tx
                                .send(EdgeToCtrlFrame::ChallengeAck {
                                    challenge_id,
                                    ok: true,
                                    error: None,
                                })
                                .await;
                        }
                        ChallengeOp::UpsertTlsAlpn01 {
                            subject,
                            token,
                            key_authorization,
                            ..
                        } => {
                            let (_, thumb_str) = key_authorization.split_once('.').unwrap();
                            let subj = SubjectId::try_new(&subject).unwrap();
                            let tok = ChallengeToken::try_new(&token).unwrap();
                            let thumb = lers::proto::JwkThumbprint::try_new(thumb_str).unwrap();
                            let ctx = ChallengeContext::new(subj, tok, &thumb);
                            let lease = edge_alpn_solver.present(&ctx).await.unwrap();
                            leases.insert(challenge_id.clone(), lease);
                            let _ = frame_tx
                                .send(EdgeToCtrlFrame::ChallengeAck {
                                    challenge_id,
                                    ok: true,
                                    error: None,
                                })
                                .await;
                        }
                        ChallengeOp::Remove { challenge_id } => {
                            if let Some(lease) = leases.remove(&challenge_id) {
                                let _ = lease.release().await;
                            }
                        }
                    },
                    CtrlToEdgeFrame::DeltaBatch { events, .. } => {
                        for ev in events {
                            if let EdgeConfigDeltaOp::UpsertCert(bundle) = ev.op {
                                let _ = upsert_cert_tx.send(*bundle);
                            }
                        }
                    }
                    _ => {}
                }
            }
            match resp_body.frame().await {
                Some(Ok(frame)) => {
                    if let Ok(data) = frame.into_data() {
                        buf.extend_from_slice(&data);
                    }
                }
                _ => break,
            }
        }
    });

    // Start local mock ACME CA server pointing HTTP-01 at Hub's http01_addr and TLS-ALPN-01 at edge_alpn_addr.
    let mock_ca = MockAcmeServer::start(handle.http01_addr().unwrap(), edge_alpn_addr).await;

    let cfg = AcmeManagerConfig {
        leaf_roots: vec![mock_ca.ca_cert_der.clone()],
        transport_options: TransportOptions {
            trust_anchors: TrustAnchors::Only(vec![mock_ca.ca_cert_der.clone()]),
            ..TransportOptions::default()
        },
        issue_options: lers::core::IssueOptions {
            poll_interval: Duration::from_millis(10),
            max_poll_interval: Duration::from_millis(50),
            ..lers::core::IssueOptions::default()
        },
        ..AcmeManagerConfig::default()
    };
    let peer = AcmeManager::with_reqwest_transport(hub.clone(), cfg.clone()).unwrap();
    let manager = AcmeManager::with_reqwest_transport(hub.clone(), cfg).unwrap();

    // 1. Issue certificate via HTTP-01 (verified against Hub fallback endpoint).
    assert!(matches!(
        manager
            .issue_acme_certificate(
                "t1".into(),
                None,
                vec![SubjectId::try_new("notexample.com").unwrap()],
                &mock_ca.directory_url,
                ChallengeType::Http01
            )
            .await,
        Err(AcmeError::Unauthorized(_))
    ));
    assert!(mock_ca.state.lock().await.orders.is_empty());
    let issue = async |manager: &AcmeManager| {
        manager
            .issue_acme_certificate(
                "t1".into(),
                Some("acme-http-1".into()),
                vec![SubjectId::try_new("http01.example.com").unwrap()],
                &mock_ca.directory_url,
                ChallengeType::Http01,
            )
            .await
    };
    let (one, two) = tokio::join!(issue(&peer), issue(&manager));
    let http_issued = one.unwrap();
    assert_eq!(two.unwrap().revision, http_issued.revision);
    assert_eq!(mock_ca.state.lock().await.orders.len(), 1);
    assert_eq!(http_issued.certificate.source, CertSource::Acme);
    assert_eq!(http_issued.certificate.subjects, vec!["http01.example.com"]);

    let edge_cert1 = tokio::time::timeout(Duration::from_secs(3), upsert_cert_rx.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(edge_cert1.id, nozdormu_proto::CertId::new("acme-http-1"));
    assert_eq!(edge_cert1.subjects, vec!["http01.example.com"]);

    // 2. Issue certificate via TLS-ALPN-01 (verified over real `acme-tls/1` handshake to edge!).
    let alpn_issued = manager
        .issue_acme_certificate(
            TenantId::new("t1"),
            Some(nozdormu_proto::CertId::new("acme-alpn-1")),
            vec![SubjectId::try_new("alpn01.example.com").unwrap()],
            &mock_ca.directory_url,
            ChallengeType::TlsAlpn01,
        )
        .await
        .unwrap();
    assert_eq!(alpn_issued.certificate.source, CertSource::Acme);
    assert_eq!(alpn_issued.certificate.subjects, vec!["alpn01.example.com"]);

    let edge_cert2 = tokio::time::timeout(Duration::from_secs(3), upsert_cert_rx.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(edge_cert2.id, nozdormu_proto::CertId::new("acme-alpn-1"));
    assert_eq!(edge_cert2.subjects, vec!["alpn01.example.com"]);

    // Verify stored certificate in CtrlStore decrypts cleanly.
    let stored = store
        .get_certificate(&nozdormu_proto::CertId::new("acme-alpn-1"))
        .await
        .unwrap()
        .unwrap();
    let projected = project_certificate(&stored, &cipher).unwrap();
    assert_eq!(
        projected.key_pem.expose_secret(),
        edge_cert2.key_pem.expose_secret()
    );

    // 3. Test check_renewals(): with default policy (~90d cert), scheduled (not renewed yet);
    // with remaining_percent = 100, triggers renewal & pushes a new UpsertCert to edge!
    let reports = manager.check_renewals().await;
    assert_eq!(reports.len(), 2);
    assert!(matches!(
        reports[0].outcome,
        lers::core::CheckOutcome::Scheduled { .. }
    ));

    let restored =
        AcmeManager::with_reqwest_transport(hub.clone(), AcmeManagerConfig::default()).unwrap();
    assert_eq!(restored.check_renewals().await.len(), 2);
    let replay = restored
        .issue_acme_certificate(
            "t1".into(),
            Some(http_issued.certificate.id.clone()),
            vec![SubjectId::try_new("http01.example.com").unwrap()],
            &mock_ca.directory_url,
            ChallengeType::Http01,
        )
        .await
        .unwrap();
    assert_eq!(replay.certificate, http_issued.certificate);
    assert_eq!(replay.revision, http_issued.revision);
    assert_eq!(mock_ca.state.lock().await.orders.len(), 2);
    let renew_cfg = AcmeManagerConfig {
        leaf_roots: vec![mock_ca.ca_cert_der.clone()],
        transport_options: TransportOptions {
            trust_anchors: TrustAnchors::Only(vec![mock_ca.ca_cert_der.clone()]),
            ..TransportOptions::default()
        },
        issue_options: lers::core::IssueOptions {
            poll_interval: Duration::from_millis(10),
            max_poll_interval: Duration::from_millis(50),
            ..lers::core::IssueOptions::default()
        },
        renewal_policy: lers::core::RenewalPolicy {
            remaining_percent: 100,
            ..lers::core::RenewalPolicy::default()
        },
        renewal_check_interval: Duration::from_millis(50),
        ..AcmeManagerConfig::default()
    };

    let renew_manager = AcmeManager::with_reqwest_transport(hub.clone(), renew_cfg).unwrap();
    let initial = renew_manager
        .issue_acme_certificate(
            TenantId::new("t1"),
            Some(nozdormu_proto::CertId::new("acme-renew-1")),
            vec![SubjectId::try_new("renew.example.com").unwrap()],
            &mock_ca.directory_url,
            ChallengeType::Http01,
        )
        .await
        .unwrap();
    let _initial_edge = tokio::time::timeout(Duration::from_secs(3), upsert_cert_rx.recv())
        .await
        .unwrap()
        .unwrap();

    let loop_handle = renew_manager.spawn_renewal_loop();
    let renewed_edge = tokio::time::timeout(Duration::from_secs(3), upsert_cert_rx.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(renewed_edge.id, nozdormu_proto::CertId::new("acme-renew-1"));
    assert_ne!(renewed_edge.chain_pem, initial.certificate.chain_pem);
    loop_handle.shutdown().await;

    let _ = edge_shutdown_tx.send(true);
    edge_agent_task.abort();
    edge_tls_task.abort();
    mock_ca.shutdown().await;
    handle.shutdown().await;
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
        "2.16.840.1.101.3.4.3.17" => Some((&::aws_lc_rs::signature::ML_DSA_44, &PKCS_ML_DSA_44)),
        "2.16.840.1.101.3.4.3.18" => Some((&::aws_lc_rs::signature::ML_DSA_65, &PKCS_ML_DSA_65)),
        "2.16.840.1.101.3.4.3.19" => Some((&::aws_lc_rs::signature::ML_DSA_87, &PKCS_ML_DSA_87)),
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
        ::aws_lc_rs::signature::UnparsedPublicKey::new(verify_alg, &pub_bytes)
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

#[test]
fn parse_key_algorithm_and_detect_cert_spki_labels() {
    let cases = [
        ("ec-p256", KeyAlgorithm::EcP256),
        ("ECDSA-P256", KeyAlgorithm::EcP256),
        ("ec-p384", KeyAlgorithm::EcP384),
        ("ecdsa-p384", KeyAlgorithm::EcP384),
        ("ed25519", KeyAlgorithm::Ed25519),
        ("rsa2048", KeyAlgorithm::Rsa2048),
        ("rsa-2048", KeyAlgorithm::Rsa2048),
        ("rsa3072", KeyAlgorithm::Rsa3072),
        ("rsa-3072", KeyAlgorithm::Rsa3072),
        ("rsa4096", KeyAlgorithm::Rsa4096),
        ("rsa-4096", KeyAlgorithm::Rsa4096),
        ("ml-dsa-44", KeyAlgorithm::MlDsa44),
        ("ml-dsa-65", KeyAlgorithm::MlDsa65),
        ("ML-DSA-87", KeyAlgorithm::MlDsa87),
    ];
    for (raw, expected) in cases {
        assert_eq!(parse_key_algorithm(raw).unwrap(), expected, "raw={raw}");
    }
    assert!(parse_key_algorithm("unknown-alg").is_err());

    for (alg, expected_label) in [
        (&PKCS_ECDSA_P256_SHA256, "ec-p256"),
        (&PKCS_ECDSA_P384_SHA384, "ec-p384"),
        (&PKCS_ED25519, "ed25519"),
        (&PKCS_ML_DSA_44, "ml-dsa-44"),
        (&PKCS_ML_DSA_65, "ml-dsa-65"),
        (&PKCS_ML_DSA_87, "ml-dsa-87"),
    ] {
        let key = Zeroizing::new(KeyPair::generate_for(alg).unwrap());
        let params = CertificateParams::new(vec!["alg.example.com".to_owned()]).unwrap();
        let cert = params.self_signed(&*key).unwrap();
        assert_eq!(
            detect_cert_key_algorithm_from_pem(&cert.pem()).as_deref(),
            Some(expected_label)
        );
    }
}

#[tokio::test]
async fn custom_pem_validation_supports_ml_dsa_44_65_87_and_rejects_mismatch() {
    let (_dir, store, cipher, _ca, hub, _tls, handle) = setup_hub_env().await;
    let manager =
        AcmeManager::with_reqwest_transport(hub.clone(), AcmeManagerConfig::default()).unwrap();

    for (idx, (alg, label)) in [
        (&PKCS_ML_DSA_44, "ml-dsa-44"),
        (&PKCS_ML_DSA_65, "ml-dsa-65"),
        (&PKCS_ML_DSA_87, "ml-dsa-87"),
    ]
    .into_iter()
    .enumerate()
    {
        let key = Zeroizing::new(KeyPair::generate_for(alg).unwrap());
        let mut params = CertificateParams::new(vec![format!("{label}.example.com")]).unwrap();
        params.distinguished_name.push(DnType::CommonName, label);
        let cert = params.self_signed(&*key).unwrap();
        let cert_pem = cert.pem();
        let key_pem = SecretText::new(key.serialize_pem());

        let other_key = Zeroizing::new(KeyPair::generate_for(alg).unwrap());
        let mismatch = manager
            .upload_custom_certificate(
                TenantId::new("t-pqc"),
                None,
                Vec::new(),
                cert_pem.clone(),
                SecretText::new(other_key.serialize_pem()),
            )
            .await
            .unwrap_err();
        assert!(matches!(mismatch, AcmeError::Crypto(_)));

        let cert_id = nozdormu_proto::CertId::new(format!("pqc-custom-{idx}"));
        let uploaded = manager
            .upload_custom_certificate(
                TenantId::new("t-pqc"),
                Some(cert_id.clone()),
                Vec::new(),
                cert_pem.clone(),
                key_pem.clone(),
            )
            .await
            .unwrap();
        assert_eq!(uploaded.certificate.source, CertSource::Custom);
        assert_eq!(
            uploaded.certificate.subjects,
            vec![format!("{label}.example.com")]
        );
        assert_eq!(
            detect_cert_key_algorithm_from_pem(&uploaded.certificate.chain_pem).as_deref(),
            Some(label)
        );

        let stored = store.get_certificate(&cert_id).await.unwrap().unwrap();
        let projected = project_certificate(&stored, &cipher).unwrap();
        assert_eq!(projected.key_pem.expose_secret(), key_pem.expose_secret());
    }

    handle.shutdown().await;
}

#[tokio::test]
async fn e2e_acme_ml_dsa_44_65_87_akp_accounts_and_account_isolation() {
    let (_dir, _store, _cipher, _ca, hub, _tls, handle) = setup_hub_env().await;
    let mock_ca = MockAcmeServer::start(
        handle.http01_addr().unwrap(),
        SocketAddr::from(([127, 0, 0, 1], 1)),
    )
    .await;

    let cfg = AcmeManagerConfig {
        leaf_roots: vec![mock_ca.ca_cert_der.clone()],
        transport_options: TransportOptions {
            trust_anchors: TrustAnchors::Only(vec![mock_ca.ca_cert_der.clone()]),
            ..TransportOptions::default()
        },
        issue_options: lers::core::IssueOptions {
            poll_interval: Duration::from_millis(10),
            max_poll_interval: Duration::from_millis(50),
            ..lers::core::IssueOptions::default()
        },
        ..AcmeManagerConfig::default()
    };
    let manager = AcmeManager::with_reqwest_transport(hub.clone(), cfg).unwrap();

    // 1. Default account (EcP256) + ML-DSA-65 cert
    let cert_ec_acct = manager
        .issue_acme_certificate_with_options(
            TenantId::new("t1"),
            Some(nozdormu_proto::CertId::new("acme-ec-acct-mldsa65")),
            vec![SubjectId::try_new("ec-acct.example.com").unwrap()],
            &mock_ca.directory_url,
            ChallengeType::Http01,
            Some(KeyAlgorithm::MlDsa65),
            None,
        )
        .await
        .unwrap();
    assert_eq!(
        detect_cert_key_algorithm_from_pem(&cert_ec_acct.certificate.chain_pem).as_deref(),
        Some("ml-dsa-65")
    );

    // 2. ML-DSA-44 / ML-DSA-65 / ML-DSA-87 accounts (RFC 9964 AKP) + matching ML-DSA certs
    for (acct_alg, cert_alg, label) in [
        (KeyAlgorithm::MlDsa44, KeyAlgorithm::MlDsa44, "ml-dsa-44"),
        (KeyAlgorithm::MlDsa65, KeyAlgorithm::MlDsa65, "ml-dsa-65"),
        (KeyAlgorithm::MlDsa87, KeyAlgorithm::MlDsa87, "ml-dsa-87"),
    ] {
        let issued = manager
            .issue_acme_certificate_with_options(
                TenantId::new("t1"),
                Some(nozdormu_proto::CertId::new(format!("acme-{label}"))),
                vec![SubjectId::try_new(&format!("{label}.acme.test")).unwrap()],
                &mock_ca.directory_url,
                ChallengeType::Http01,
                Some(cert_alg),
                Some(acct_alg),
            )
            .await
            .unwrap();
        assert_eq!(
            detect_cert_key_algorithm_from_pem(&issued.certificate.chain_pem).as_deref(),
            Some(label)
        );
    }

    // Verify account isolation: EcP256 uses legacy `acct_<sha256(dir)>` while ML-DSA uses
    // `acct_<sha256(dir#alg)>`, and MockAcmeServer observed both non-AKP and AKP accounts.
    {
        use lers::storage::AccountId;
        use nozdormu_ctrl_store::sha256_hex;

        let dir_str = mock_ca.directory_url.as_str();
        let legacy_hex = sha256_hex(dir_str.as_bytes());
        let legacy_id = AccountId::try_new(&format!("acct_{}", &legacy_hex[..24])).unwrap();
        assert!(
            manager
                .hub()
                .store()
                .load_acme_account(legacy_id.as_str())
                .await
                .unwrap()
                .is_some()
        );

        for alg in [
            KeyAlgorithm::MlDsa44,
            KeyAlgorithm::MlDsa65,
            KeyAlgorithm::MlDsa87,
        ] {
            let pqc_hex = sha256_hex(format!("{dir_str}#{}", alg.name()).as_bytes());
            let pqc_id = AccountId::try_new(&format!("acct_{}", &pqc_hex[..24])).unwrap();
            assert_ne!(pqc_id, legacy_id);
            assert!(
                manager
                    .hub()
                    .store()
                    .load_acme_account(pqc_id.as_str())
                    .await
                    .unwrap()
                    .is_some()
            );
        }
    }
    {
        let guard = mock_ca.state.lock().await;
        assert_eq!(guard.accounts.len(), 4);
        assert!(guard.account_ktys.values().any(|k| k == "AKP"));
        assert!(guard.account_ktys.values().any(|k| k == "EC"));
    }

    mock_ca.shutdown().await;
    handle.shutdown().await;
}

#[tokio::test]
async fn pqc_strict_acme_transport_rejects_classical_only_and_accepts_pqc_server() {
    let (_dir, _store, _cipher, _ca, hub, _tls, handle) = setup_hub_env().await;
    let classical_ca = MockAcmeServer::start_classical_only(
        handle.http01_addr().unwrap(),
        SocketAddr::from(([127, 0, 0, 1], 1)),
    )
    .await;

    // 1. pqc_strict = false connects and issues against classical-only server via fallback.
    let len_cfg = AcmeManagerConfig {
        leaf_roots: vec![classical_ca.ca_cert_der.clone()],
        transport_options: TransportOptions {
            trust_anchors: TrustAnchors::Only(vec![classical_ca.ca_cert_der.clone()]),
            ..TransportOptions::default()
        },
        issue_options: lers::core::IssueOptions {
            poll_interval: Duration::from_millis(10),
            max_poll_interval: Duration::from_millis(50),
            ..lers::core::IssueOptions::default()
        },
        pqc_strict: false,
        ..AcmeManagerConfig::default()
    };
    let lenient_mgr = AcmeManager::with_reqwest_transport(hub.clone(), len_cfg).unwrap();
    let ok = lenient_mgr
        .issue_acme_certificate(
            TenantId::new("t1"),
            None,
            vec![SubjectId::try_new("classical-ok.example.com").unwrap()],
            &classical_ca.directory_url,
            ChallengeType::Http01,
        )
        .await;
    assert!(
        ok.is_ok(),
        "pqc_strict=false should fall back cleanly: {ok:?}"
    );

    // 2. pqc_strict = true rejects classical-only ACME server.
    let strict_classical_cfg = AcmeManagerConfig {
        leaf_roots: vec![classical_ca.ca_cert_der.clone()],
        transport_options: TransportOptions {
            trust_anchors: TrustAnchors::Only(vec![classical_ca.ca_cert_der.clone()]),
            ..TransportOptions::default()
        },
        pqc_strict: true,
        ..AcmeManagerConfig::default()
    };
    let strict_mgr =
        AcmeManager::with_pqc_reqwest_transport(hub.clone(), strict_classical_cfg).unwrap();
    let err = strict_mgr
        .issue_acme_certificate(
            TenantId::new("t1"),
            None,
            vec![SubjectId::try_new("classical-reject.example.com").unwrap()],
            &classical_ca.directory_url,
            ChallengeType::Http01,
        )
        .await
        .unwrap_err();
    assert!(
        matches!(
            err,
            AcmeError::Core(_)
                | AcmeError::Http(_)
                | AcmeError::Issue(_)
                | AcmeError::Lifecycle(zilliax::Error::Issuer(_))
        ),
        "expected TLS handshake/transport error for classical-only ACME server, got {err:?}"
    );
    classical_ca.shutdown().await;

    // 3. pqc_strict = true succeeds against PQC-enabled ACME server.
    let pqc_ca = MockAcmeServer::start(
        handle.http01_addr().unwrap(),
        SocketAddr::from(([127, 0, 0, 1], 1)),
    )
    .await;
    let strict_pqc_cfg = AcmeManagerConfig {
        leaf_roots: vec![pqc_ca.ca_cert_der.clone()],
        transport_options: TransportOptions {
            trust_anchors: TrustAnchors::Only(vec![pqc_ca.ca_cert_der.clone()]),
            ..TransportOptions::default()
        },
        issue_options: lers::core::IssueOptions {
            poll_interval: Duration::from_millis(10),
            max_poll_interval: Duration::from_millis(50),
            ..lers::core::IssueOptions::default()
        },
        default_cert_key_algorithm: Some(KeyAlgorithm::MlDsa65),
        default_account_key_algorithm: KeyAlgorithm::MlDsa65,
        pqc_strict: true,
        ..AcmeManagerConfig::default()
    };
    let strict_pqc_mgr =
        AcmeManager::<PqcReqwestTransport>::with_pqc_reqwest_transport(hub.clone(), strict_pqc_cfg)
            .unwrap();
    let issued = strict_pqc_mgr
        .issue_acme_certificate(
            TenantId::new("t1"),
            None,
            vec![SubjectId::try_new("pqc-strict.example.com").unwrap()],
            &pqc_ca.directory_url,
            ChallengeType::Http01,
        )
        .await
        .unwrap();
    assert_eq!(
        detect_cert_key_algorithm_from_pem(&issued.certificate.chain_pem).as_deref(),
        Some("ml-dsa-65")
    );

    pqc_ca.shutdown().await;
    handle.shutdown().await;
}

struct RecordingDnsSink {
    ops: std::sync::Mutex<Vec<(String, Dns01ChallengeOp)>>,
}

impl RecordingDnsSink {
    fn new() -> Self {
        Self {
            ops: std::sync::Mutex::new(Vec::new()),
        }
    }
}

impl DnsSyncSink for RecordingDnsSink {
    fn apply_snapshot(&self, _snapshot: DnsClusterSnapshot) {}
    fn apply_delta_batch(&self, _from: Revision, _to: Revision, _events: Vec<DnsRevisionEvent>) {}
    fn apply_health_snapshot(&self, _health: GslbHealthSnapshot) {}
    fn apply_dns01_challenge(
        &self,
        challenge_id: &str,
        op: &Dns01ChallengeOp,
    ) -> Result<(), String> {
        self.ops
            .lock()
            .unwrap()
            .push((challenge_id.to_owned(), op.clone()));
        Ok(())
    }
}

fn encode_dns_name_wire(domain: &str) -> Vec<u8> {
    let mut out = Vec::new();
    for label in domain.trim_end_matches('.').split('.') {
        if !label.is_empty() {
            out.push(u8::try_from(label.len()).unwrap());
            out.extend_from_slice(label.as_bytes());
        }
    }
    out.push(0);
    out
}

fn parse_qname(packet: &[u8], mut offset: usize) -> Option<(String, usize)> {
    let mut labels = Vec::new();
    loop {
        let len = *packet.get(offset)? as usize;
        offset += 1;
        if len == 0 {
            break;
        }
        let end = offset.checked_add(len)?;
        let label = std::str::from_utf8(packet.get(offset..end)?).ok()?;
        labels.push(label.to_ascii_lowercase());
        offset = end;
    }
    Some((format!("{}.", labels.join(".")), offset))
}

async fn spawn_cname_stub_dns(from_fqdn: &'static str, to_fqdn: &'static str) -> SocketAddr {
    let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = socket.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buf = [0u8; 512];
        while let Ok((len, peer)) = socket.recv_from(&mut buf).await {
            let pkt = &buf[..len];
            if pkt.len() < 12 {
                continue;
            }
            let Some((qname, qname_end)) = parse_qname(pkt, 12) else {
                continue;
            };
            if pkt.len() < qname_end + 4 {
                continue;
            }
            let qtype = u16::from_be_bytes([pkt[qname_end], pkt[qname_end + 1]]);
            let mut resp = Vec::with_capacity(256);
            resp.extend_from_slice(&pkt[0..2]); // ID
            // QR=1, RD=1, RA=1
            let rd = pkt[2] & 0x01;
            resp.push(0x80 | rd);

            if qname == from_fqdn && qtype == 5 {
                resp.push(0x80); // NOERROR
                resp.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT=1
                resp.extend_from_slice(&1u16.to_be_bytes()); // ANCOUNT=1
                resp.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT=0
                resp.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT=0
                resp.extend_from_slice(&pkt[12..qname_end + 4]); // Question
                // Answer: CNAME
                resp.extend_from_slice(&encode_dns_name_wire(from_fqdn));
                resp.extend_from_slice(&5u16.to_be_bytes()); // TYPE CNAME
                resp.extend_from_slice(&1u16.to_be_bytes()); // CLASS IN
                resp.extend_from_slice(&60u32.to_be_bytes()); // TTL
                let target_wire = encode_dns_name_wire(to_fqdn);
                resp.extend_from_slice(&u16::try_from(target_wire.len()).unwrap().to_be_bytes());
                resp.extend_from_slice(&target_wire);
            } else {
                resp.push(0x80); // NOERROR empty
                resp.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT=1
                resp.extend_from_slice(&0u16.to_be_bytes()); // ANCOUNT=0
                resp.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT=0
                resp.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT=0
                resp.extend_from_slice(&pkt[12..qname_end + 4]);
            }
            let _ = socket.send_to(&resp, peer).await;
        }
    });
    addr
}

#[tokio::test]
async fn self_hosted_dns01_solver_handles_direct_wildcard_and_cname_delegation() {
    let dir = TempDir::new().unwrap();
    let store: Arc<dyn CtrlStore> = Arc::new(
        RedbCtrlStore::open(dir.path().join("dns01.redb"))
            .await
            .unwrap(),
    );
    let cipher = Arc::new(EnvelopeCipher::new(1, [0x44u8; 32]).unwrap());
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
        Arc::clone(&cipher),
        Arc::clone(&ca),
        WatchHubConfig::default(),
    );

    // Seed managed authoritative zone `dcv.noz.test`.
    store
        .upsert_dns_zone(DnsZoneConfig {
            id: DnsZoneId::new("z-dcv"),
            tenant_id: TenantId::new("t1"),
            origin: "dcv.noz.test".to_owned(),
            primary_ns: "ns1.dcv.noz.test".to_owned(),
            admin_mbox: "hostmaster.dcv.noz.test".to_owned(),
            soa_serial: 1,
            refresh_secs: 3600,
            retry_secs: 600,
            expire_secs: 86400,
            minimum_ttl_secs: 60,
            ns_records: vec!["ns1.dcv.noz.test".to_owned()],
            dnssec_enabled: false,
            enabled: true,
        })
        .await
        .unwrap();

    let sink = Arc::new(RecordingDnsSink::new());
    hub.attach_dns_sync_sink(Arc::clone(&sink) as Arc<dyn DnsSyncSink>)
        .await
        .unwrap();

    let stub_dns_addr = spawn_cname_stub_dns(
        "_acme-challenge.customer.test.",
        "_acme-challenge.dcv.noz.test.",
    )
    .await;
    let locator = Arc::new(ZoneLocator::with_nameservers(&[stub_dns_addr]).unwrap());

    let mgr = AcmeManager::with_reqwest_transport(hub.clone(), AcmeManagerConfig::default())
        .unwrap()
        .with_self_hosted_dns01_locator(Arc::clone(&locator));
    let solver: SelfHostedDns01Solver = mgr.self_hosted_dns01_solver("t1".into());
    assert_eq!(solver.challenge_type(), ChallengeType::Dns01);

    let thumb = JwkThumbprint::from_digest(&[0x55; 32]);

    // 1. Direct wildcard domain under managed zone `*.dcv.noz.test`
    let direct_ctx = ChallengeContext::new(
        SubjectId::try_new("*.dcv.noz.test").unwrap(),
        ChallengeToken::try_new("tok-direct-1234567890abcdef").unwrap(),
        &thumb,
    );
    let expected_txt_1 = direct_ctx.dns01_txt_value().as_str().to_owned();
    let lease1 = solver.present(&direct_ctx).await.unwrap();
    {
        let ops = sink.ops.lock().unwrap();
        assert_eq!(ops.len(), 1);
        match &ops[0].1 {
            Dns01ChallengeOp::Upsert(l) => {
                assert_eq!(l.fqdn, "_acme-challenge.dcv.noz.test.");
                assert_eq!(l.txt_value, expected_txt_1);
            }
            other @ Dns01ChallengeOp::Remove { .. } => panic!("unexpected op: {other:?}"),
        }
    }
    lease1.release().await.unwrap();

    // 2. External wildcard `*.customer.test` with CNAME delegation to `_acme-challenge.dcv.noz.test.`
    let cname_ctx = ChallengeContext::new(
        SubjectId::try_new("*.customer.test").unwrap(),
        ChallengeToken::try_new("tok-cname-2345678901abcdef").unwrap(),
        &thumb,
    );
    let expected_txt_2 = cname_ctx.dns01_txt_value().as_str().to_owned();
    let lease2 = solver.present(&cname_ctx).await.unwrap();
    {
        let ops = sink.ops.lock().unwrap();
        let last = ops.last().unwrap();
        match &last.1 {
            Dns01ChallengeOp::Upsert(l) => {
                assert_eq!(l.fqdn, "_acme-challenge.dcv.noz.test.");
                assert_eq!(l.txt_value, expected_txt_2);
            }
            other @ Dns01ChallengeOp::Remove { .. } => panic!("unexpected op: {other:?}"),
        }
    }
    lease2.release().await.unwrap();

    // 3. Unhosted domain without CNAME delegation must fail cleanly.
    let unhosted_ctx = ChallengeContext::new(
        SubjectId::try_new("unhosted.other.test").unwrap(),
        ChallengeToken::try_new("tok-unhosted-3456789012abcdef").unwrap(),
        &thumb,
    );
    let err = solver.present(&unhosted_ctx).await.unwrap_err();
    assert!(matches!(err, SolverError::Dns(_)), "got {err:?}");

    // 4. IP subject must be rejected with UnsupportedSubject.
    let ip_ctx = ChallengeContext::new(
        SubjectId::try_new("192.0.2.1").unwrap(),
        ChallengeToken::try_new("tok-ip-4567890123abcdef").unwrap(),
        &thumb,
    );
    let err = solver.present(&ip_ctx).await.unwrap_err();
    assert!(matches!(err, SolverError::UnsupportedSubject { .. }));
}
