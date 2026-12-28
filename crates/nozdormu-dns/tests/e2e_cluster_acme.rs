#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::too_many_lines,
    clippy::too_many_arguments,
    clippy::similar_names
)]
//! M9 End-to-End Cluster & Self-Hosted ACME `DNS-01` Integration Tests:
//! 1. Control-plane (`RedbCtrlStore` + `ClusterCa` + `WatchHub` + `HubServer` + `CtrlApiServer`)
//!    + `nozdormu-cli` declarative `ApplyManifest` (`dns_zones`, `dns_records`, `gslb_pools`,
//!      `geo_overrides`) + `DNSSEC` enablement/`DS` export
//! 2. Cold enrollment -> `PQC mTLS` `/hub/v1/dns-stream` `FullSnapshot`, `DeltaBatch`,
//!    `GslbHealthSnapshot` (triggered via real Edge `/hub/v1/stream` 5xx/disconnect), and
//!    `RenewNodeCert` rotation -> live `UDP` & `PQC DoH` resolution + `DNSSEC` verification
//! 3. `ML-KEM-1024` offline autonomous `NOZDNSS1` cold boot after control-plane shutdown, plus
//!    tamper & truncation rejection with zero panic
//! 4. `CNAME`-delegated ACME `DNS-01` wildcard (`*.customer.test`) certificate issuance closed loop
//!    using local RFC 8555 Mock ACME HTTPS server (verifying `TXT` directly against real
//!    `nozdormu-dns` `UDP` port), local customer external authoritative DNS (`CNAME`), real `lers`
//!    (`AcmeManager` + `SelfHostedDns01Solver` + `ZoneLocator`), `WatchHub`, and `nozdormu-dns`,
//!    including automatic `TXT` lease cleanup after issuance.

#[path = "../../nozdormu-ctrl-pki/tests/support/mod.rs"]
mod support;

use std::collections::{BTreeMap, HashMap};
use std::convert::Infallible;
use std::fs;
use std::net::{Ipv4Addr, SocketAddr};
use std::pin::Pin;
use std::str::FromStr as _;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::Bytes;
use futures_util::future::poll_fn;
use http::header::{CONTENT_TYPE, HeaderName};
use http::{Method, Request, Response, StatusCode};
use http_body_util::{BodyExt as _, Full};
use hyper::body::{Body, Frame, Incoming};
use hyper::client::conn::http2;
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto;
use lers::core::TrustAnchors;
use lers::crypto::{KeyAlgorithm, dns01_txt_value};
use lers::proto::{
    ChallengeToken, ChallengeType, JwkThumbprint, KeyAuthorization, SubjectId, base64url,
};
use nozdormu_cli::{ApplyManifest, CtrlClient, DnsRecordApplySpec};
use nozdormu_ctrl_acme::{
    AcmeManager, AcmeManagerConfig, ZoneLocator, detect_cert_key_algorithm_from_pem,
};
use nozdormu_ctrl_api::dto::{
    DnsZoneUpsertRequest, GeoOverrideUpsertRequest, GslbPoolUpsertRequest, UpsertTenantRequest,
};
use nozdormu_ctrl_api::{CtrlApiConfig, CtrlApiServer, CtrlApiServerHandle};
use nozdormu_ctrl_hub::{
    ChallengeQuorumPolicy, HubServer, HubServerConfig, HubServerHandle, WatchHub, WatchHubConfig,
};
use nozdormu_ctrl_pki::{ClusterCa, ClusterCaConfig};
use nozdormu_ctrl_store::{CtrlStore, EnvelopeCipher, RedbCtrlStore, sha256_bytes};
use nozdormu_dns::{
    DnsClusterConfig, DnsConfig, DnsListenersConfig, DnsMode, DnsProberConfig, DnsRrlConfig,
    DnsRuntime, DnsTlsConfig, DnsTlsIdentityEntry,
};
use nozdormu_dns_agent::{DNS_SNAPSHOT_MAGIC_V1, KEM_KEY_V1_LEN, KEY_MAGIC_V1};
use nozdormu_dns_dnssec::{
    DNSKEY_FLAGS_KSK, DNSKEY_FLAGS_ZSK, verify_ds_against_dnskey, verify_rrsig_with_dnskey,
};
use nozdormu_dns_gslb::current_unix_secs;
use nozdormu_dns_wire::{
    DnsKeyData, DnsMessage, DnsName, DnsQuestion, DnsRecord, DsData, Edns0Opt, RCode, RData,
    RecordType, decode_message, encode_message,
};
use nozdormu_proto::tls::{cluster_mtls_provider, pqc_priority_provider, pqc_strict_provider};
use nozdormu_proto::{
    ApiTokenDto, ApiTokenRole, DnsRecordData, DnsRecordId, DnsZoneId, EdgeToCtrlFrame,
    GslbEndpoint, GslbPoolId, HealthCheckConfig, NodeId, Revision, SecretText, SiteId,
    SiteMetricsSummary, TenantId, encode_frame,
};
use rcgen::{
    BasicConstraints, CertificateParams, CertificateSigningRequestParams, DnType,
    ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair, PKCS_ECDSA_P256_SHA256, PKCS_ML_DSA_44,
    PKCS_ML_DSA_65, PKCS_ML_DSA_87, PublicKeyData, SanType, SignatureAlgorithm,
};
use rustls::pki_types::pem::PemObject as _;
use rustls::pki_types::{CertificateDer, CertificateSigningRequestDer, PrivateKeyDer, ServerName};
use rustls::{ClientConfig, RootCertStore, ServerConfig};
use tempfile::TempDir;
use tokio::net::{TcpListener, TcpStream, UdpSocket};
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

fn name(s: &str) -> DnsName {
    DnsName::from_str(s).expect("valid dns name")
}

fn make_query(id: u16, qname: &str, qtype: RecordType, do_bit: bool) -> DnsMessage {
    let mut msg = DnsMessage::new_query(id, DnsQuestion::new(name(qname), qtype));
    if do_bit {
        msg.edns = Some(Edns0Opt::new(1232, true));
    }
    msg
}

async fn udp_query(addr: SocketAddr, msg: &DnsMessage) -> DnsMessage {
    let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let wire = encode_message(msg, 1232).unwrap();
    sock.send_to(&wire, addr).await.unwrap();
    let mut buf = vec![0u8; 4096];
    let (n, _) = tokio::time::timeout(Duration::from_secs(3), sock.recv_from(&mut buf))
        .await
        .expect("UDP recv timeout")
        .unwrap();
    decode_message(&buf[..n]).unwrap()
}

async fn pqc_doh_post(addr: SocketAddr, cert_pem: &str, msg: &DnsMessage) -> DnsMessage {
    let mut roots = RootCertStore::empty();
    for cert in CertificateDer::pem_slice_iter(cert_pem.as_bytes()) {
        roots.add(cert.unwrap()).unwrap();
    }
    let mut tls_cfg = ClientConfig::builder_with_provider(pqc_strict_provider())
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    tls_cfg.alpn_protocols = vec![b"h2".to_vec()];

    let connector = TlsConnector::from(Arc::new(tls_cfg));
    let tcp = TcpStream::connect(addr).await.unwrap();
    let tls = connector
        .connect(ServerName::try_from("localhost").unwrap(), tcp)
        .await
        .unwrap();
    assert_eq!(
        tls.get_ref()
            .1
            .negotiated_key_exchange_group()
            .unwrap()
            .name(),
        rustls::NamedGroup::X25519MLKEM768
    );

    let (mut sender, conn) = http2::Builder::new(TokioExecutor::new())
        .handshake(TokioIo::new(tls))
        .await
        .unwrap();
    tokio::spawn(async move {
        let _ = conn.await;
    });

    let wire = encode_message(msg, 65_535).unwrap();
    let req = Request::builder()
        .method(Method::POST)
        .uri("https://localhost/dns-query")
        .header(CONTENT_TYPE, "application/dns-message")
        .body(Full::new(Bytes::from(wire)))
        .unwrap();
    let resp = sender.send_request(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    decode_message(&body).unwrap()
}

async fn wait_until(timeout: Duration, step: &str, mut cond: impl AsyncFnMut() -> bool) {
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        if cond().await {
            return;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for condition: {step}"
        );
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
}

struct CtrlHarness {
    _dir: TempDir,
    store: Arc<dyn CtrlStore>,
    _cipher: Arc<EnvelopeCipher>,
    ca: Arc<ClusterCa>,
    hub: WatchHub,
    hub_handle: HubServerHandle,
    api_handle: CtrlApiServerHandle,
    admin_token: String,
}

impl CtrlHarness {
    async fn start(zone_locator: Option<Arc<ZoneLocator>>) -> Self {
        let dir = TempDir::new().unwrap();
        let store: Arc<dyn CtrlStore> = Arc::new(
            RedbCtrlStore::open(dir.path().join("ctrl.redb"))
                .await
                .unwrap(),
        );
        let cipher = Arc::new(EnvelopeCipher::new(1, [0x42u8; 32]).unwrap());
        let ca = Arc::new(
            ClusterCa::load_or_init(
                Arc::clone(&store),
                Arc::clone(&cipher),
                ClusterCaConfig::default(),
            )
            .await
            .unwrap(),
        );

        let admin_token = "noz_admin_m9_dns_e2e_token".to_owned();
        store
            .ensure_bootstrap_admin_token(
                ApiTokenDto {
                    id: "tok_admin".to_owned(),
                    name: "m9-admin".to_owned(),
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
                challenge_quorum: ChallengeQuorumPolicy::RequireAllConnected,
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
                http01_addr: None,
                tls_identity,
                mtls_tls_identity: None,
                provider: None,
            },
        )
        .serve()
        .await
        .unwrap();

        let mut acme =
            AcmeManager::with_reqwest_transport(hub.clone(), AcmeManagerConfig::default()).unwrap();
        if let Some(loc) = zone_locator {
            acme = acme.with_self_hosted_dns01_locator(loc);
        }
        let acme = Arc::new(acme);
        let api_handle = CtrlApiServer::new(
            hub.clone(),
            acme,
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
            hub_handle,
            api_handle,
            admin_token,
        }
    }

    fn cli_client(&self) -> CtrlClient {
        CtrlClient::new(
            &format!("http://{}", self.api_handle.listen_addr()),
            SecretText::new(self.admin_token.as_str()),
            None,
        )
        .unwrap()
    }

    async fn shutdown(self) {
        self.api_handle.shutdown().await;
        self.hub_handle.shutdown().await;
    }
}

fn cluster_dns_config(
    node_id: &str,
    state_dir: std::path::PathBuf,
    enroll_addr: SocketAddr,
    mtls_addr: SocketAddr,
    join_token: Option<String>,
    ctrl_ca_pem: Option<String>,
    doh_cert_pem: Option<String>,
    doh_key_pem: Option<String>,
) -> DnsConfig {
    let (doh_addrs, tls) = match (doh_cert_pem, doh_key_pem) {
        (Some(c), Some(k)) => (
            vec![SocketAddr::from(([127, 0, 0, 1], 0))],
            DnsTlsConfig {
                automatic: None,
                pqc_strict: true,
                identities: vec![DnsTlsIdentityEntry {
                    cert_pem: Some(c),
                    key_pem: Some(k),
                    subjects: vec!["localhost".to_owned(), "127.0.0.1".to_owned()],
                    is_fallback: true,
                    ..Default::default()
                }],
            },
        ),
        _ => (Vec::new(), DnsTlsConfig::default()),
    };

    DnsConfig {
        mode: DnsMode::Cluster,
        workers: Some(2),
        drain_timeout_secs: 2,
        log_level: "error".to_owned(),
        listeners: DnsListenersConfig {
            udp: vec![SocketAddr::from(([127, 0, 0, 1], 0))],
            udp_workers: 1,
            tcp: vec![SocketAddr::from(([127, 0, 0, 1], 0))],
            dot: Vec::new(),
            doh: doh_addrs,
            admin: Some(SocketAddr::from(([127, 0, 0, 1], 0))),
        },
        tls,
        rrl: DnsRrlConfig {
            enabled: false,
            ..Default::default()
        },
        prober: DnsProberConfig {
            enabled: false,
            ..Default::default()
        },
        cluster: Some(DnsClusterConfig {
            node_id: node_id.to_owned(),
            state_dir,
            enroll_url: format!("https://127.0.0.1:{}", enroll_addr.port()),
            watch_url: format!("https://127.0.0.1:{}", mtls_addr.port()),
            join_token,
            join_token_path: None,
            ctrl_ca_pem,
            ctrl_ca_path: None,
            snapshot_key_path: None,
            heartbeat_interval_ms: 100,
            reconnect_base_delay_ms: 50,
            reconnect_max_delay_ms: 200,
        }),
        ..Default::default()
    }
}

async fn connect_mock_edge_stream(
    ca: &ClusterCa,
    mtls_addr: SocketAddr,
    node_id: &NodeId,
) -> (mpsc::Sender<Bytes>, tokio::task::JoinHandle<()>) {
    let jt = ca
        .issue_join_token(Some(node_id.clone()), nozdormu_proto::NodeRole::Edge, 300)
        .await
        .unwrap();
    let (request, enrolled_key) = support::prepare(
        &ca,
        node_id,
        nozdormu_proto::NodeRole::Edge,
        jt.raw_token.expose_secret(),
    );
    let enrolled = ca.enroll_node(request).await.unwrap();

    let mut roots = RootCertStore::empty();
    for cert in CertificateDer::pem_slice_iter(enrolled.cluster_ca_pem.as_bytes()) {
        roots.add(cert.unwrap()).unwrap();
    }
    let client_certs: Vec<CertificateDer<'static>> =
        CertificateDer::pem_slice_iter(enrolled.node_cert_pem.as_bytes())
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
    let client_key =
        PrivateKeyDer::from_pem_slice(enrolled_key.expose_secret().as_bytes()).unwrap();

    let mut tls_cfg = ClientConfig::builder_with_provider(cluster_mtls_provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(roots)
        .with_client_auth_cert(client_certs, client_key)
        .unwrap();
    tls_cfg.alpn_protocols = vec![b"h2".to_vec()];

    let connector = TlsConnector::from(Arc::new(tls_cfg));
    let tcp = TcpStream::connect(mtls_addr).await.unwrap();
    let tls = connector
        .connect(ServerName::try_from("localhost").unwrap(), tcp)
        .await
        .unwrap();
    let (mut sender, h2_conn) = http2::Builder::new(TokioExecutor::new())
        .handshake(TokioIo::new(tls))
        .await
        .unwrap();
    let conn_task = tokio::spawn(async move {
        let _ = h2_conn.await;
    });

    let (tx, rx) = mpsc::channel::<Bytes>(16);
    let req = Request::builder()
        .method(Method::POST)
        .uri("/hub/v1/stream")
        .header("host", "localhost")
        .header(CONTENT_TYPE, nozdormu_proto::framing::WATCH_CONTENT_TYPE)
        .body(ChannelBody { rx })
        .unwrap();
    let resp = sender.send_request(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let mut in_body = resp.into_body();
    let drain_task = tokio::spawn(async move {
        let _sender_keepalive = sender;
        while let Some(Ok(_)) = poll_fn(|cx| Pin::new(&mut in_body).poll_frame(cx)).await {}
        conn_task.abort();
    });

    let hello = encode_frame(&EdgeToCtrlFrame::Hello {
        node_id: node_id.clone(),
        last_seen_rev: Revision::ZERO,
        capabilities: vec!["edge".to_owned()],
    })
    .unwrap();
    tx.send(Bytes::from(hello)).await.unwrap();

    (tx, drain_task)
}

#[tokio::test]
async fn cluster_cli_apply_pqc_mtls_delta_health_cert_rotation_and_nozdnss1_offline_autonomy() {
    let ctrl = CtrlHarness::start(None).await;
    let client = ctrl.cli_client();

    // 1. Declaratively create Tenant, GSLB pools (primary + backup), Geo override, Zone, and Records
    //    via `nozdormu-cli` `ApplyManifest`!
    let edge_node_id = NodeId::new("edge-gslb-01");
    let (mock_edge_tx, mock_edge_task) =
        connect_mock_edge_stream(&ctrl.ca, ctrl.hub_handle.mtls_addr(), &edge_node_id).await;
    wait_until(Duration::from_secs(3), "mock edge connected", async || {
        ctrl.hub.is_node_connected(&edge_node_id).await
    })
    .await;

    let manifest = ApplyManifest {
        tenants: vec![UpsertTenantRequest {
            certificates: None,
            id: TenantId::new("t-dns"),
            name: "DNS E2E Tenant".to_owned(),
            enabled: true,
        }],
        upstreams: Vec::new(),
        waf_profiles: Vec::new(),
        certs: Vec::new(),
        sites: Vec::new(),
        geo_overrides: vec![GeoOverrideUpsertRequest {
            id: "ovr-bj".to_owned(),
            cidr: "203.0.113.0/24".to_owned(),
            country: Some("CN".to_owned()),
            region: Some("BJ".to_owned()),
            asn: Some(4134),
            isp_tag: Some("ct".to_owned()),
            lat_e7: Some(399_042_000),
            lon_e7: Some(1_164_074_000),
        }],
        gslb_pools: vec![
            GslbPoolUpsertRequest {
                id: GslbPoolId::new("pool-backup"),
                tenant_id: Some(TenantId::new("t-dns")),
                endpoints: vec![GslbEndpoint {
                    id: "ep-bk-1".to_owned(),
                    ipv4: Some(Ipv4Addr::new(198, 51, 100, 200)),
                    ipv6: None,
                    node_id: None,
                    country: Some("US".to_owned()),
                    region: Some("VA".to_owned()),
                    lat_e7: 390_438_000,
                    lon_e7: -774_874_000,
                    asns: Vec::new(),
                    isp_tags: Vec::new(),
                    weight: 100,
                    max_conns: 1000,
                    probe_port: None,
                    probe_tls: false,
                    enabled: true,
                }],
                backup_pool_id: None,
                max_answers: 1,
                ttl_secs: 45,
                overload_threshold_bps: 9000,
                error_5xx_threshold_bps: 1000,
                health_check: HealthCheckConfig::default(),
                fail_open: true,
            },
            GslbPoolUpsertRequest {
                id: GslbPoolId::new("pool-primary"),
                tenant_id: Some(TenantId::new("t-dns")),
                endpoints: vec![GslbEndpoint {
                    id: "ep-edge-1".to_owned(),
                    ipv4: Some(Ipv4Addr::new(10, 88, 1, 1)),
                    ipv6: Some("2001:db8:88::1".parse().unwrap()),
                    node_id: Some(edge_node_id.clone()),
                    country: Some("CN".to_owned()),
                    region: Some("BJ".to_owned()),
                    lat_e7: 399_042_000,
                    lon_e7: 1_164_074_000,
                    asns: vec![4134],
                    isp_tags: vec!["ct".to_owned()],
                    weight: 100,
                    max_conns: 1000,
                    probe_port: None,
                    probe_tls: false,
                    enabled: true,
                }],
                backup_pool_id: Some(GslbPoolId::new("pool-backup")),
                max_answers: 1,
                ttl_secs: 30,
                overload_threshold_bps: 9000,
                error_5xx_threshold_bps: 1000,
                health_check: HealthCheckConfig::default(),
                fail_open: true,
            },
        ],
        dns_zones: vec![DnsZoneUpsertRequest {
            id: DnsZoneId::new("z-cluster"),
            tenant_id: Some(TenantId::new("t-dns")),
            origin: "cluster.noz.test".to_owned(),
            primary_ns: "ns1.cluster.noz.test".to_owned(),
            admin_mbox: "hostmaster.cluster.noz.test".to_owned(),
            soa_serial: 2_026_121_501,
            refresh_secs: 3600,
            retry_secs: 600,
            expire_secs: 86_400,
            minimum_ttl_secs: 300,
            ns_records: vec!["ns1.cluster.noz.test".to_owned()],
            dnssec_enabled: false,
            enabled: true,
        }],
        dns_records: vec![
            DnsRecordApplySpec {
                id: DnsRecordId::new("rec-apex"),
                zone_id: DnsZoneId::new("z-cluster"),
                tenant_id: Some(TenantId::new("t-dns")),
                name: "@".to_owned(),
                ttl: 30,
                geo_view: None,
                asn_filter: Vec::new(),
                enabled: true,
                data: DnsRecordData::Alias {
                    target_name: None,
                    gslb_pool_id: Some(GslbPoolId::new("pool-primary")),
                },
            },
            DnsRecordApplySpec {
                id: DnsRecordId::new("rec-www"),
                zone_id: DnsZoneId::new("z-cluster"),
                tenant_id: Some(TenantId::new("t-dns")),
                name: "www".to_owned(),
                ttl: 30,
                geo_view: None,
                asn_filter: Vec::new(),
                enabled: true,
                data: DnsRecordData::GslbPool {
                    pool_id: GslbPoolId::new("pool-primary"),
                    synthesize_https: true,
                    https_alpn: vec!["h3".to_owned(), "h2".to_owned()],
                    https_port: None,
                },
            },
            DnsRecordApplySpec {
                id: DnsRecordId::new("rec-static"),
                zone_id: DnsZoneId::new("z-cluster"),
                tenant_id: Some(TenantId::new("t-dns")),
                name: "static".to_owned(),
                ttl: 60,
                geo_view: None,
                asn_filter: Vec::new(),
                enabled: true,
                data: DnsRecordData::A(Ipv4Addr::new(192, 0, 2, 11)),
            },
        ],
    };

    let apply_report = client
        .apply_manifest(manifest, std::path::Path::new("."))
        .await
        .unwrap();
    assert_eq!(apply_report.dns_zones_applied, 1);
    assert_eq!(apply_report.dns_records_applied, 3);
    assert_eq!(apply_report.gslb_pools_applied, 2);
    assert_eq!(apply_report.geo_overrides_applied, 1);

    // Enable ECDSAP256SHA256 DNSSEC & export DS via nozdormu-cli client
    let dnssec_resp = client
        .enable_zone_dnssec(&DnsZoneId::new("z-cluster"), false)
        .await
        .unwrap();
    assert!(dnssec_resp.zone.dnssec_enabled);
    assert_eq!(dnssec_resp.ds_records.len(), 1);
    let ds_export = client
        .get_zone_dnssec_ds(&DnsZoneId::new("z-cluster"))
        .await
        .unwrap();
    assert_eq!(ds_export.ds_records.len(), 1);
    let ds_dto = &ds_export.ds_records[0];
    let ds_digest = (0..ds_dto.digest_hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&ds_dto.digest_hex[i..i + 2], 16).unwrap())
        .collect::<Vec<_>>();
    let exported_ds = DsData {
        key_tag: ds_dto.key_tag,
        algorithm: ds_dto.algorithm,
        digest_type: ds_dto.digest_type,
        digest: ds_digest,
    };

    // 2. Enroll & cold-start real `nozdormu-dns` cluster node
    let dns_node_id = NodeId::new("dns-cluster-01");
    let jt = client
        .create_join_token(
            Some(dns_node_id.clone()),
            nozdormu_proto::NodeRole::Dns,
            Some(300),
        )
        .await
        .unwrap();

    let doh_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
    let doh_cert = CertificateParams::new(vec!["localhost".to_owned(), "127.0.0.1".to_owned()])
        .unwrap()
        .self_signed(&doh_key)
        .unwrap();
    let doh_cert_pem = doh_cert.pem();
    let doh_key_pem = doh_key.serialize_pem();

    let dns_dir = TempDir::new().unwrap();
    let state_dir = dns_dir.path().join("state");
    let cfg = cluster_dns_config(
        dns_node_id.as_str(),
        state_dir.clone(),
        ctrl.hub_handle.enroll_addr(),
        ctrl.hub_handle.mtls_addr(),
        Some(jt.join_token.expose_secret().to_owned()),
        Some(ctrl.ca.ca_cert_pem().to_owned()),
        Some(doh_cert_pem.clone()),
        Some(doh_key_pem.clone()),
    );
    let dns = DnsRuntime::start(&cfg).await.unwrap();
    let udp_addr = dns.udp_addrs()[0];
    let doh_addr = dns.doh_addrs()[0];
    let agent = dns.agent().unwrap();

    let expected_rev = ctrl.store.current_dns_revision().await.unwrap();
    wait_until(
        Duration::from_secs(5),
        "dns FullSnapshot applied",
        async || agent.is_connected() && agent.applied_rev() >= expected_rev,
    )
    .await;

    // Verify NOZKEMK1 + NOZDNSS1 + 0o600 permissions
    let key_bytes = fs::read(state_dir.join("dns_snapshot.key")).unwrap();
    assert_eq!(key_bytes.len(), KEM_KEY_V1_LEN);
    assert!(key_bytes.starts_with(KEY_MAGIC_V1));
    let enc_bytes = fs::read(state_dir.join("dns_snapshot.enc")).unwrap();
    assert!(enc_bytes.starts_with(DNS_SNAPSHOT_MAGIC_V1));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        for fname in [
            "identity/current/key.pem",
            "dns_snapshot.key",
            "dns_snapshot.enc",
        ] {
            let mode = fs::metadata(state_dir.join(fname))
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600, "{fname} must have 0o600 permissions");
        }
    }

    // Verify UDP & PQC DoH resolution + DNSSEC DS->KSK->ZSK->RRSIG verification
    let now_unix = u32::try_from(current_unix_secs()).unwrap();
    let zone_name = name("cluster.noz.test.");
    let dk_resp = pqc_doh_post(
        doh_addr,
        &doh_cert_pem,
        &make_query(0x5001, "cluster.noz.test.", RecordType::DNSKEY, true),
    )
    .await;
    let ksk: DnsKeyData = dk_resp
        .answers
        .iter()
        .find_map(|r| match &r.rdata {
            RData::DNSKEY(dk) if dk.flags == DNSKEY_FLAGS_KSK => Some(dk.clone()),
            _ => None,
        })
        .unwrap();
    let zsk: DnsKeyData = dk_resp
        .answers
        .iter()
        .find_map(|r| match &r.rdata {
            RData::DNSKEY(dk) if dk.flags == DNSKEY_FLAGS_ZSK => Some(dk.clone()),
            _ => None,
        })
        .unwrap();
    verify_ds_against_dnskey(&zone_name, &exported_ds, &ksk).unwrap();

    let apex_resp = udp_query(
        udp_addr,
        &make_query(0x5002, "cluster.noz.test.", RecordType::A, true),
    )
    .await;
    assert_eq!(apex_resp.header.rcode, RCode::NoError);
    assert_eq!(
        apex_resp.answers[0].rdata,
        RData::A(Ipv4Addr::new(10, 88, 1, 1))
    );
    let apex_a_rrs: Vec<DnsRecord> = apex_resp
        .answers
        .iter()
        .filter(|r| r.rtype == RecordType::A)
        .cloned()
        .collect();
    let RData::RRSIG(apex_sig) = &apex_resp
        .answers
        .iter()
        .find(|r| r.rtype == RecordType::RRSIG)
        .unwrap()
        .rdata
    else {
        panic!("expected RRSIG");
    };
    verify_rrsig_with_dnskey(&zone_name, apex_sig, &apex_a_rrs, &zsk, now_unix).unwrap();

    // 3. DeltaBatch live push via CtrlApi / nozdormu-cli
    let delta_resp = client
        .upsert_dns_record(
            &DnsZoneId::new("z-cluster"),
            &nozdormu_ctrl_api::dto::DnsRecordUpsertRequest {
                id: DnsRecordId::new("rec-delta"),
                tenant_id: Some(TenantId::new("t-dns")),
                name: "delta".to_owned(),
                ttl: 60,
                geo_view: None,
                asn_filter: Vec::new(),
                enabled: true,
                data: DnsRecordData::A(Ipv4Addr::new(192, 0, 2, 99)),
            },
        )
        .await
        .unwrap();
    wait_until(
        Duration::from_secs(5),
        "dns DeltaBatch applied",
        async || agent.applied_rev() >= delta_resp.revision,
    )
    .await;

    let r_delta = udp_query(
        udp_addr,
        &make_query(0x5003, "delta.cluster.noz.test.", RecordType::A, false),
    )
    .await;
    assert_eq!(
        r_delta.answers[0].rdata,
        RData::A(Ipv4Addr::new(192, 0, 2, 99))
    );

    // 4. GslbHealthSnapshot live sync: mock edge reports 5xx rate >= 1000 bps -> switches to backup VIP!
    let metrics_frame = encode_frame(&EdgeToCtrlFrame::MetricsAggregate {
        node_id: edge_node_id.clone(),
        window_secs: 10,
        sites: vec![SiteMetricsSummary {
            site_id: SiteId::new("site-1"),
            requests_total: 100,
            status_5xx: 25, // 2500 bps >= 1000 bps threshold
            ..Default::default()
        }],
    })
    .unwrap();
    mock_edge_tx.send(Bytes::from(metrics_frame)).await.unwrap();

    wait_until(
        Duration::from_secs(5),
        "GSLB 5xx failover to backup VIP",
        async || {
            let r = udp_query(
                udp_addr,
                &make_query(0x5004, "www.cluster.noz.test.", RecordType::A, false),
            )
            .await;
            r.answers.first().map(|a| &a.rdata) == Some(&RData::A(Ipv4Addr::new(198, 51, 100, 200)))
        },
    )
    .await;

    // 5. RenewNodeCert rotation -> atomic disk update + immediate reconnect + subsequent DeltaBatch
    let cert_before = fs::read_to_string(state_dir.join("identity/current/fullchain.pem")).unwrap();
    let _renewed = client.renew_node_cert(&dns_node_id).await.unwrap();
    wait_until(
        Duration::from_secs(5),
        "RenewNodeCert rotated identity/current/fullchain.pem on DNS node",
        async || {
            fs::read_to_string(state_dir.join("identity/current/fullchain.pem"))
                .is_ok_and(|cur| cur != cert_before)
                && agent.is_connected()
        },
    )
    .await;

    let post_rot = client
        .upsert_dns_record(
            &DnsZoneId::new("z-cluster"),
            &nozdormu_ctrl_api::dto::DnsRecordUpsertRequest {
                id: DnsRecordId::new("rec-post-rot"),
                tenant_id: Some(TenantId::new("t-dns")),
                name: "rotated".to_owned(),
                ttl: 60,
                geo_view: None,
                asn_filter: Vec::new(),
                enabled: true,
                data: DnsRecordData::A(Ipv4Addr::new(192, 0, 2, 123)),
            },
        )
        .await
        .unwrap();
    wait_until(
        Duration::from_secs(5),
        "post-rotation DeltaBatch applied",
        async || agent.applied_rev() >= post_rot.revision,
    )
    .await;

    // 6. ML-KEM-1024 NOZDNSS1 Offline Autonomy: shut down DNS node & control plane completely
    drop(mock_edge_tx);
    mock_edge_task.abort();
    let report = dns.shutdown().await;
    assert!(report.clean);
    ctrl.shutdown().await;

    let closed_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let closed_addr = closed_listener.local_addr().unwrap();
    drop(closed_listener);

    let offline_cfg = cluster_dns_config(
        dns_node_id.as_str(),
        state_dir.clone(),
        closed_addr,
        closed_addr,
        None,
        None,
        None,
        None,
    );
    let offline_dns = DnsRuntime::start(&offline_cfg).await.unwrap();
    assert!(offline_dns.agent().unwrap().applied_rev() >= post_rot.revision);
    let offline_udp = offline_dns.udp_addrs()[0];

    let off_rot = udp_query(
        offline_udp,
        &make_query(0x5005, "rotated.cluster.noz.test.", RecordType::A, true),
    )
    .await;
    assert_eq!(off_rot.header.rcode, RCode::NoError);
    assert_eq!(
        off_rot.answers[0].rdata,
        RData::A(Ipv4Addr::new(192, 0, 2, 123))
    );
    let off_rrs: Vec<DnsRecord> = off_rot
        .answers
        .iter()
        .filter(|r| r.rtype == RecordType::A)
        .cloned()
        .collect();
    let RData::RRSIG(off_sig) = &off_rot
        .answers
        .iter()
        .find(|r| r.rtype == RecordType::RRSIG)
        .unwrap()
        .rdata
    else {
        panic!("expected RRSIG in offline autonomy response");
    };
    verify_rrsig_with_dnskey(
        &name("rotated.cluster.noz.test."),
        off_sig,
        &off_rrs,
        &zsk,
        u32::try_from(current_unix_secs()).unwrap(),
    )
    .unwrap();

    let off_report = offline_dns.shutdown().await;
    assert!(off_report.clean);

    // 7. Tampered & truncated `dns_snapshot.enc` must fail cleanly without panic
    let orig_enc = fs::read(state_dir.join("dns_snapshot.enc")).unwrap();
    let mut tampered = orig_enc.clone();
    let last_idx = tampered.len() - 1;
    tampered[last_idx] ^= 0xFF;
    fs::write(state_dir.join("dns_snapshot.enc"), &tampered).unwrap();
    assert!(
        DnsRuntime::start(&offline_cfg).await.is_err(),
        "tampered NOZDNSS1 snapshot must fail cold boot"
    );

    fs::write(state_dir.join("dns_snapshot.enc"), &orig_enc[..32]).unwrap();
    assert!(
        DnsRuntime::start(&offline_cfg).await.is_err(),
        "truncated NOZDNSS1 snapshot must fail cold boot"
    );
}

// ---------------------------------------------------------------------------
// Test 2: CNAME-Delegated ACME DNS-01 Wildcard Issuance Closed Loop
// ---------------------------------------------------------------------------

async fn spawn_customer_authoritative_dns(
    forward_dns: Arc<tokio::sync::RwLock<Option<SocketAddr>>>,
) -> (SocketAddr, watch::Sender<bool>, tokio::task::JoinHandle<()>) {
    let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = sock.local_addr().unwrap();
    let (shutdown_tx, mut shutdown_rx) = watch::channel(false);

    let challenge_name = name("_acme-challenge.customer.test.");
    let cname_target = name("_acme-challenge.dcv.noz.test.");
    let zone_apex = name("customer.test.");

    let task = tokio::spawn(async move {
        let mut buf = [0u8; 2048];
        loop {
            tokio::select! {
                biased;
                changed = shutdown_rx.changed() => {
                    if changed.is_err() || *shutdown_rx.borrow() {
                        break;
                    }
                }
                recv = sock.recv_from(&mut buf) => {
                    if let Ok((n, peer)) = recv
                        && let Ok(req) = decode_message(&buf[..n])
                        && let Some(q) = req.questions.first()
                    {
                        let qname = q.name.to_canonical();
                        if !qname.is_subdomain_of(&zone_apex)
                            && let Some(upstream) = *forward_dns.read().await
                        {
                            let fwd_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
                            if fwd_sock.send_to(&buf[..n], upstream).await.is_ok() {
                                let mut fwd_buf = [0u8; 4096];
                                if let Ok(Ok((fn_len, _))) = tokio::time::timeout(
                                    Duration::from_secs(2),
                                    fwd_sock.recv_from(&mut fwd_buf),
                                )
                                .await
                                {
                                    let _ = sock.send_to(&fwd_buf[..fn_len], peer).await;
                                    continue;
                                }
                            }
                        }

                        let mut resp = DnsMessage::new_response(&req, RCode::NoError);
                        resp.header.aa = true;
                        if qname == challenge_name && (q.qtype == RecordType::CNAME || q.qtype == RecordType::TXT) {
                            resp.answers.push(DnsRecord::new(
                                challenge_name.clone(),
                                60,
                                RData::CNAME(cname_target.clone()),
                            ));
                        } else if qname == zone_apex && q.qtype == RecordType::SOA {
                            resp.answers.push(DnsRecord::new(
                                zone_apex.clone(),
                                60,
                                RData::SOA {
                                    mname: name("ns1.customer.test."),
                                    rname: name("hostmaster.customer.test."),
                                    serial: 1,
                                    refresh: 3600,
                                    retry: 600,
                                    expire: 86_400,
                                    minimum: 60,
                                },
                            ));
                        } else if qname.is_subdomain_of(&zone_apex) {
                            resp.header.rcode = RCode::NxDomain;
                        } else {
                            resp.header.rcode = RCode::NoError;
                        }
                        if let Ok(wire) = encode_message(&resp, 1232) {
                            let _ = sock.send_to(&wire, peer).await;
                        }
                    }
                }
            }
        }
    });

    (addr, shutdown_tx, task)
}

async fn verify_dns01_via_real_dns(
    customer_dns_addr: SocketAddr,
    nozdormu_dns_udp: SocketAddr,
    subject: &str,
    expected_txt: &str,
) -> bool {
    let base = subject.strip_prefix("*.").unwrap_or(subject);
    let customer_challenge = name(&format!("_acme-challenge.{base}."));

    // 1. Ask customer external authoritative DNS for CNAME delegation
    let cname_resp = udp_query(
        customer_dns_addr,
        &make_query(
            0x7001,
            &customer_challenge.to_string(),
            RecordType::CNAME,
            false,
        ),
    )
    .await;
    let delegated_target = cname_resp.answers.iter().find_map(|r| match &r.rdata {
        RData::CNAME(target) => Some(target.clone()),
        _ => None,
    });
    let Some(target_fqdn) = delegated_target else {
        return false;
    };

    // 2. Directly query real `nozdormu-dns` UDP port for TXT at the delegated target!
    let txt_resp = udp_query(
        nozdormu_dns_udp,
        &make_query(0x7002, &target_fqdn.to_string(), RecordType::TXT, false),
    )
    .await;
    if txt_resp.header.rcode != RCode::NoError {
        return false;
    }
    txt_resp.answers.iter().any(|r| match &r.rdata {
        RData::TXT(chunks) => {
            let joined: Vec<u8> = chunks.iter().flat_map(|c| c.iter().copied()).collect();
            joined == expected_txt.as_bytes()
        }
        _ => false,
    })
}

struct MockDns01CaState {
    base_url: String,
    ca_cert_pem: String,
    ca_key_pem: String,
    customer_dns_addr: SocketAddr,
    nozdormu_dns_udp: SocketAddr,
    nonce_seq: AtomicU64,
    account_thumbprint: Option<JwkThumbprint>,
    orders: HashMap<String, MockDns01Order>,
    authzs: HashMap<String, MockDns01Authz>,
    certs: HashMap<String, String>,
    next_id: u64,
}

struct MockDns01Order {
    status: &'static str,
    authz_ids: Vec<String>,
    cert_id: Option<String>,
}

struct MockDns01Authz {
    requested_subject: String,
    identifier_value: String,
    wildcard: bool,
    status: &'static str,
    dns01_token: String,
    dns01_status: &'static str,
}

struct MockDns01AcmeServer {
    directory_url: Url,
    ca_cert_der: CertificateDer<'static>,
    shutdown_tx: watch::Sender<bool>,
    task: Option<tokio::task::JoinHandle<()>>,
}

impl MockDns01AcmeServer {
    async fn start(customer_dns_addr: SocketAddr, nozdormu_dns_udp: SocketAddr) -> Self {
        let ca_key = Zeroizing::new(KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap());
        let mut ca_params = CertificateParams::default();
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        ca_params
            .distinguished_name
            .push(DnType::CommonName, "Mock DNS-01 ACME Root CA");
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

        let mut tls_cfg = ServerConfig::builder_with_provider(pqc_priority_provider())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(srv_certs, srv_key_der)
            .unwrap();
        tls_cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        let acceptor = TlsAcceptor::from(Arc::new(tls_cfg));

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let base_url = format!("https://127.0.0.1:{}", addr.port());

        let state = Arc::new(tokio::sync::Mutex::new(MockDns01CaState {
            base_url: base_url.clone(),
            ca_cert_pem,
            ca_key_pem,
            customer_dns_addr,
            nozdormu_dns_udp,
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
                                        async move { Ok::<_, Infallible>(handle_dns01_acme_req(state, req).await) }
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

async fn handle_dns01_acme_req(
    state: Arc<tokio::sync::Mutex<MockDns01CaState>>,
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
            &serde_json::json!({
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

    let jws: serde_json::Value =
        serde_json::from_slice(&body_bytes).unwrap_or(serde_json::Value::Null);
    let protected_b64 = jws
        .get("protected")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("");
    let protected_json: serde_json::Value = base64url::decode(protected_b64)
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or(serde_json::Value::Null);
    let payload_b64 = jws
        .get("payload")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("");
    let payload: serde_json::Value = if payload_b64.is_empty() {
        serde_json::Value::Null
    } else {
        base64url::decode(payload_b64)
            .ok()
            .and_then(|b| serde_json::from_slice(&b).ok())
            .unwrap_or(serde_json::Value::Null)
    };

    if method == Method::POST && path == "/new-account" {
        let mut guard = state.lock().await;
        if let Some(jwk_obj) = protected_json
            .get("jwk")
            .and_then(serde_json::Value::as_object)
        {
            let kty = jwk_obj
                .get("kty")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("");
            let thumb_keys: &[&str] = if kty == "AKP" {
                &["alg", "kty", "pub"]
            } else {
                &["crv", "e", "kty", "n", "x", "y"]
            };
            let mut canonical = BTreeMap::new();
            for key in thumb_keys {
                if let Some(val) = jwk_obj.get(*key).and_then(serde_json::Value::as_str) {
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
            &serde_json::json!({
                "status": "valid",
                "contact": payload.get("contact").cloned().unwrap_or_else(|| serde_json::json!([])),
                "orders": format!("{base_url}/acct/1/orders"),
            }),
            Some(&acct_url),
        );
    }

    if method == Method::POST && path == "/new-order" {
        let mut guard = state.lock().await;
        let order_num = guard.next_id;
        guard.next_id += 1;
        let order_id = format!("order-{order_num}");
        let mut authz_ids = Vec::new();
        let mut authz_urls = Vec::new();
        if let Some(idents) = payload
            .get("identifiers")
            .and_then(serde_json::Value::as_array)
        {
            for ident in idents {
                let raw_val = ident
                    .get("value")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("");
                let (wildcard, base_val) = match raw_val.strip_prefix("*.") {
                    Some(rest) => (true, rest.to_owned()),
                    None => (false, raw_val.to_owned()),
                };
                let authz_num = guard.next_id;
                guard.next_id += 1;
                let authz_id = format!("authz-{authz_num}");
                authz_urls.push(format!("{base_url}/authz/{authz_id}"));
                let dns_tok = format!("dns01_tok_{authz_num}_cccccccccccccccccccccccccccc");
                guard.authzs.insert(
                    authz_id.clone(),
                    MockDns01Authz {
                        requested_subject: raw_val.to_owned(),
                        identifier_value: base_val,
                        wildcard,
                        status: "pending",
                        dns01_token: dns_tok,
                        dns01_status: "pending",
                    },
                );
                authz_ids.push(authz_id);
            }
        }
        guard.orders.insert(
            order_id.clone(),
            MockDns01Order {
                status: "pending",
                authz_ids,
                cert_id: None,
            },
        );
        let order_url = format!("{base_url}/order/{order_id}");
        return acme_json(
            StatusCode::CREATED,
            &nonce,
            &serde_json::json!({
                "status": "pending",
                "identifiers": payload.get("identifiers").cloned().unwrap_or_else(|| serde_json::json!([])),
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
            &serde_json::json!({
                "identifier": { "type": "dns", "value": authz.identifier_value },
                "wildcard": authz.wildcard,
                "status": authz.status,
                "challenges": [
                    {
                        "type": "dns-01",
                        "url": format!("{base_url}/chall/{authz_id}/dns-01"),
                        "status": authz.dns01_status,
                        "token": authz.dns01_token,
                    }
                ]
            }),
            None,
        );
    }

    if let Some(rest) = path.strip_prefix("/chall/")
        && let Some((authz_id, kind)) = rest.split_once('/')
    {
        let (subject, token, thumbprint, cust_dns, noz_dns) = {
            let guard = state.lock().await;
            let authz = guard.authzs.get(authz_id).unwrap();
            (
                authz.requested_subject.clone(),
                authz.dns01_token.clone(),
                guard.account_thumbprint.clone().unwrap(),
                guard.customer_dns_addr,
                guard.nozdormu_dns_udp,
            )
        };

        let parsed_tok = ChallengeToken::try_new(&token).unwrap();
        let ka = KeyAuthorization::new(&parsed_tok, &thumbprint);
        let expected_txt = dns01_txt_value(&ka);

        let verified =
            verify_dns01_via_real_dns(cust_dns, noz_dns, &subject, expected_txt.as_str()).await;

        let mut guard = state.lock().await;
        let authz = guard.authzs.get_mut(authz_id).unwrap();
        if verified {
            authz.status = "valid";
            authz.dns01_status = "valid";
        } else {
            authz.status = "invalid";
            authz.dns01_status = "invalid";
        }
        for order in guard.orders.values_mut() {
            if order.authz_ids.iter().any(|id| id == authz_id) {
                order.status = if verified { "ready" } else { "invalid" };
            }
        }
        return acme_json(
            StatusCode::OK,
            &nonce,
            &serde_json::json!({
                "type": kind,
                "url": format!("{base_url}/chall/{authz_id}/{kind}"),
                "status": if verified { "valid" } else { "invalid" },
                "token": token,
            }),
            None,
        );
    }

    if let Some(rest) = path.strip_prefix("/order/") {
        if let Some(order_id) = rest.strip_suffix("/finalize") {
            let csr_b64 = payload
                .get("csr")
                .and_then(serde_json::Value::as_str)
                .unwrap();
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
                .filter_map(|id| guard.authzs.get(id).map(|a| a.requested_subject.clone()))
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
            let identifiers: Vec<serde_json::Value> = authz_ids
                .iter()
                .filter_map(|id| guard.authzs.get(id))
                .map(|a| serde_json::json!({ "type": "dns", "value": a.requested_subject }))
                .collect();

            return acme_json(
                StatusCode::OK,
                &nonce,
                &serde_json::json!({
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
        let identifiers: Vec<serde_json::Value> = authz_ids
            .iter()
            .filter_map(|id| guard.authzs.get(id))
            .map(|a| serde_json::json!({ "type": "dns", "value": a.requested_subject }))
            .collect();
        let mut body = serde_json::json!({
            "status": status,
            "identifiers": identifiers,
            "authorizations": authz_urls,
            "finalize": format!("{base_url}/order/{rest}/finalize"),
        });
        if let Some(ref cid) = cert_id {
            body["certificate"] = serde_json::json!(format!("{base_url}/cert/{cid}"));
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
    body: &serde_json::Value,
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
                        if let GeneralName::DNSName(dns) = gn {
                            sans.push((*dns).to_owned());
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
        if let Some(SanType::DnsName(d)) = params.subject_alt_names.first() {
            params
                .distinguished_name
                .push(DnType::CommonName, d.as_str().to_owned());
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

#[tokio::test]
async fn cname_delegated_acme_dns01_wildcard_issuance_and_lease_cleanup() {
    let forward_dns = Arc::new(tokio::sync::RwLock::new(None));
    let (customer_dns_addr, cust_stop_tx, cust_task) =
        spawn_customer_authoritative_dns(Arc::clone(&forward_dns)).await;
    let locator = Arc::new(ZoneLocator::with_nameservers(&[customer_dns_addr]).unwrap());
    let ctrl = CtrlHarness::start(Some(locator)).await;
    let client = ctrl.cli_client();

    // Seed delegated authoritative zone `dcv.noz.test`
    let apply_report = client
        .apply_manifest(
            ApplyManifest {
                tenants: vec![UpsertTenantRequest {
                    certificates: Some(nozdormu_proto::CertificatePolicy {
                        domains: ["customer.test".to_owned()].into(),
                        targets: None,
                    }),
                    id: TenantId::new("t-acme"),
                    name: "ACME DNS-01 Tenant".to_owned(),
                    enabled: true,
                }],
                dns_zones: vec![DnsZoneUpsertRequest {
                    id: DnsZoneId::new("z-dcv"),
                    tenant_id: Some(TenantId::new("t-acme")),
                    origin: "dcv.noz.test".to_owned(),
                    primary_ns: "ns1.dcv.noz.test".to_owned(),
                    admin_mbox: "hostmaster.dcv.noz.test".to_owned(),
                    soa_serial: 1,
                    refresh_secs: 3600,
                    retry_secs: 600,
                    expire_secs: 86_400,
                    minimum_ttl_secs: 60,
                    ns_records: vec!["ns1.dcv.noz.test".to_owned()],
                    dnssec_enabled: false,
                    enabled: true,
                }],
                ..Default::default()
            },
            std::path::Path::new("."),
        )
        .await
        .unwrap();
    assert_eq!(apply_report.dns_zones_applied, 1);

    // Start real `nozdormu-dns` cluster node
    let dns_node_id = NodeId::new("dns-acme-01");
    let jt = client
        .create_join_token(
            Some(dns_node_id.clone()),
            nozdormu_proto::NodeRole::Dns,
            Some(300),
        )
        .await
        .unwrap();
    let dns_dir = TempDir::new().unwrap();
    let cfg = cluster_dns_config(
        dns_node_id.as_str(),
        dns_dir.path().join("state"),
        ctrl.hub_handle.enroll_addr(),
        ctrl.hub_handle.mtls_addr(),
        Some(jt.join_token.expose_secret().to_owned()),
        Some(ctrl.ca.ca_cert_pem().to_owned()),
        None,
        None,
    );
    let dns = DnsRuntime::start(&cfg).await.unwrap();
    let dns_udp_addr = dns.udp_addrs()[0];
    *forward_dns.write().await = Some(dns_udp_addr);
    let agent = dns.agent().unwrap();

    let init_rev = ctrl.store.current_dns_revision().await.unwrap();
    wait_until(
        Duration::from_secs(5),
        "ACME test dns node synced",
        async || {
            agent.is_connected()
                && agent.applied_rev() >= init_rev
                && ctrl.hub.is_dns_node_connected(&dns_node_id).await
        },
    )
    .await;

    // Start local RFC 8555 Mock ACME CA that directly queries `dns_udp_addr` for TXT
    let mock_acme = MockDns01AcmeServer::start(customer_dns_addr, dns_udp_addr).await;

    let mut acme_cfg = AcmeManagerConfig::default();
    acme_cfg.leaf_roots = vec![mock_acme.ca_cert_der.clone()];
    acme_cfg.transport_options.trust_anchors =
        TrustAnchors::Only(vec![mock_acme.ca_cert_der.clone()]);
    acme_cfg.issue_options.poll_interval = Duration::from_millis(10);
    acme_cfg.issue_options.max_poll_interval = Duration::from_millis(50);

    acme_cfg
        .set_resolver(
            "t-acme",
            &["*.customer.test".into()],
            Some(&mock_acme.directory_url),
        )
        .unwrap();
    let acme = AcmeManager::with_reqwest_transport(ctrl.hub.clone(), acme_cfg)
        .unwrap()
        .with_self_hosted_dns01_locator(Arc::new(
            ZoneLocator::with_nameservers(&[customer_dns_addr]).unwrap(),
        ));

    // Issue ML-DSA-65 wildcard certificate `*.customer.test` via CNAME-delegated DNS-01!
    let issued = acme
        .issue_acme_certificate_with_options(
            TenantId::new("t-acme"),
            Some(nozdormu_proto::CertId::new("wild-customer-pqc")),
            vec![SubjectId::try_new("*.customer.test").unwrap()],
            &mock_acme.directory_url,
            ChallengeType::Dns01,
            Some(KeyAlgorithm::MlDsa65),
            Some(KeyAlgorithm::EcP256),
        )
        .await
        .unwrap();

    assert_eq!(
        detect_cert_key_algorithm_from_pem(&issued.certificate.chain_pem).as_deref(),
        Some("ml-dsa-65")
    );
    assert!(
        issued
            .certificate
            .subjects
            .contains(&"*.customer.test".to_owned())
    );

    // Verify X.509 leaf SAN really contains `*.customer.test`
    let leaf_der = CertificateDer::from_pem_slice(issued.certificate.chain_pem.as_bytes()).unwrap();
    let (_, x509) = x509_parser::parse_x509_certificate(leaf_der.as_ref()).unwrap();
    let san_ext = x509.subject_alternative_name().unwrap().unwrap();
    assert!(
        san_ext
            .value
            .general_names
            .iter()
            .any(|gn| matches!(gn, GeneralName::DNSName(d) if *d == "*.customer.test"))
    );

    // Verify ephemeral TXT lease is automatically cleaned up on `nozdormu-dns`
    wait_until(
        Duration::from_secs(3),
        "ACME TXT lease cleaned up",
        async || {
            let resp = udp_query(
                dns_udp_addr,
                &make_query(
                    0x7777,
                    "_acme-challenge.dcv.noz.test.",
                    RecordType::TXT,
                    false,
                ),
            )
            .await;
            resp.header.rcode == RCode::NxDomain && resp.answers.is_empty()
        },
    )
    .await;

    let rev = ctrl.store.current_revision().await.unwrap();
    acme.check_renewals().await;
    let resolver = ctrl
        .store
        .list_certificate_lifecycles(None)
        .await
        .unwrap()
        .into_iter()
        .find(|r| r.is_resolver())
        .unwrap();
    assert!(
        resolver.state.serving().is_some(),
        "{:?}",
        resolver.state.failure
    );
    assert!(resolver.state.proofs.is_empty());
    assert_eq!(ctrl.store.current_revision().await.unwrap(), rev);
    assert!(
        ctrl.store
            .get_certificate(&resolver.id())
            .await
            .unwrap()
            .is_none()
    );
    let idle = AcmeManager::with_reqwest_transport(ctrl.hub.clone(), AcmeManagerConfig::default())
        .unwrap();
    idle.check_renewals().await;
    let removed = ctrl
        .store
        .get_certificate_lifecycle(&resolver.id())
        .await
        .unwrap()
        .unwrap();
    assert!(removed.state.withdrawn);
    assert!(removed.state.serving().is_none());
    mock_acme.shutdown().await;
    let _ = cust_stop_tx.send(true);
    let _ = cust_task.await;
    let report = dns.shutdown().await;
    assert!(report.clean);
    ctrl.shutdown().await;
}
