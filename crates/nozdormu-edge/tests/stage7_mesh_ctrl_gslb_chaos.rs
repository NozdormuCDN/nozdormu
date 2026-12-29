//! Stage M3 chaos E2E test:
//! 1. `WatchHub` + `HubServer` + `AuthoritativeEngine` (`DnsSyncSink`) + 3 cluster-mode
//!    `nozdormu-edge` nodes (`pop-tyo`, `pop-sjc`, `pop-fra`) with `[mesh] enabled = true`.
//! 2. Verifies automatic `MeshRosterV1` secret/peer convergence, `GET /mesh/status`,
//!    Prometheus `nozdormu_mesh_*` metrics, and live `MeshGslbHealthV1` delivery to DNS.
//! 3. Kills `HubServer` completely, then breaks `pop-tyo`'s direct origin pool -> asserts pure
//!    P2P self-heal reroutes `GET` traffic onto `pop-sjc`'s `windlord` QUIC relay in `< 300 ms`.
//! 4. Verifies GSLB closed-loop signaling (`relay_rescued`, `all_egress_isolated`, `fail_open`).

#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::too_many_lines,
    clippy::print_stderr
)]

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::str::FromStr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use bytes::Bytes;
use http::{Method, Request, Response, StatusCode};
use http_body_util::{BodyExt as _, Empty, Full};
use hyper::client::conn::http1;
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto;
use nozdormu_ctrl_hub::{
    ChallengeQuorumPolicy, DnsSyncSink, HubServer, HubServerConfig, WatchHub, WatchHubConfig,
};
use nozdormu_ctrl_pki::{ClusterCa, ClusterCaConfig};
use nozdormu_ctrl_store::UpstreamPoolConfig;
use nozdormu_ctrl_store::{CtrlStore, EnvelopeCipher, RedbCtrlStore};
use nozdormu_dns_geo::GeoEngine;
use nozdormu_dns_gslb::{AuthoritativeEngine, QueryContext};
use nozdormu_dns_wire::{DnsMessage, DnsName, DnsQuestion, RData, RecordType};
use nozdormu_edge::{
    AdminConfig, ClusterConfig, EdgeConfig, EdgeMode, EdgeRuntime, EdgeServerHandle,
    ListenersConfig, MeshConfig, StandaloneCacheConfig,
};
use nozdormu_proto::{
    CachePolicyConfig, CompressionConfig, Dns01ChallengeOp, DnsClusterSnapshot, DnsRecordConfig,
    DnsRecordData, DnsRecordId, DnsRevisionEvent, DnsZoneConfig, DnsZoneId, EdgeUpstreamPoolConfig,
    GslbEndpoint, GslbHealthSnapshot, GslbPoolConfig, GslbPoolId, HealthCheckConfig, IpAclConfig,
    LbPolicy, MeshExecutionMode, MeshGslbHealthSnapshotV1, MeshGslbNodeHealthDto, NodeId, Revision,
    SiteConfig, SiteId, SiteWafBinding, TenantConfig, TenantId, UpstreamEndpoint, UpstreamPoolId,
    WafMode,
};
use tempfile::TempDir;
use tokio::net::{TcpListener, TcpStream};

struct TestDnsSink {
    engine: Arc<AuthoritativeEngine>,
    mesh_updates: Arc<AtomicUsize>,
}

impl DnsSyncSink for TestDnsSink {
    fn apply_snapshot(&self, snapshot: DnsClusterSnapshot) {
        let _ = self.engine.apply_cluster_snapshot(snapshot);
    }

    fn apply_delta_batch(
        &self,
        _from_rev: Revision,
        _to_rev: Revision,
        events: Vec<DnsRevisionEvent>,
    ) {
        let _ = self.engine.apply_delta_events(&events);
    }

    fn apply_health_snapshot(&self, health: GslbHealthSnapshot) {
        self.engine.apply_health_snapshot(health);
    }

    fn apply_mesh_gslb_health(&self, snapshot: MeshGslbHealthSnapshotV1) {
        self.mesh_updates.fetch_add(1, Ordering::Relaxed);
        self.engine.apply_mesh_gslb_health(snapshot);
    }

    fn apply_dns01_challenge(
        &self,
        _challenge_id: &str,
        _op: &Dns01ChallengeOp,
    ) -> Result<(), String> {
        Ok(())
    }
}

async fn spawn_origin(hits: Arc<AtomicUsize>) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let server = auto::Builder::new(TokioExecutor::new());
        while let Ok((stream, _)) = listener.accept().await {
            let hits = Arc::clone(&hits);
            let server = server.clone();
            tokio::spawn(async move {
                let svc = service_fn(move |req: Request<hyper::body::Incoming>| {
                    let hits = Arc::clone(&hits);
                    async move {
                        hits.fetch_add(1, Ordering::Relaxed);
                        let _ = req.into_body().collect().await;
                        Ok::<_, std::convert::Infallible>(
                            Response::builder()
                                .status(StatusCode::OK)
                                .body(Full::new(Bytes::from_static(b"origin-ok")))
                                .unwrap(),
                        )
                    }
                });
                let _ = server.serve_connection(TokioIo::new(stream), svc).await;
            });
        }
    });
    addr
}

async fn http_get(addr: SocketAddr, host: &str, path: &str) -> (StatusCode, Bytes) {
    let tcp = TcpStream::connect(addr).await.unwrap();
    let (mut sender, conn) = http1::handshake(TokioIo::new(tcp)).await.unwrap();
    tokio::spawn(async move {
        let _ = conn.await;
    });
    let req = Request::builder()
        .method(Method::GET)
        .uri(path)
        .header("host", host)
        .body(Empty::<Bytes>::new())
        .unwrap();
    let resp = sender.send_request(req).await.unwrap();
    let status = resp.status();
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    (status, body)
}

fn gslb_ep(id: &str, ip: Ipv4Addr) -> GslbEndpoint {
    GslbEndpoint {
        id: id.to_owned(),
        ipv4: Some(ip),
        ipv6: None,
        node_id: Some(NodeId::new(id)),
        country: Some("JP".to_owned()),
        region: Some("tyo".to_owned()),
        lat_e7: 356_762_000,
        lon_e7: 1_396_503_000,
        asns: vec![],
        isp_tags: vec![],
        weight: 100,
        max_conns: 1000,
        enabled: true,
        probe_port: None,
        probe_tls: false,
    }
}

fn dns_query_a(engine: &AuthoritativeEngine) -> (Vec<Ipv4Addr>, u32) {
    let qname = DnsName::from_str("cdn.example.com.").unwrap();
    let query = DnsMessage::new_query(0x4242, DnsQuestion::new(qname, RecordType::A));
    let ctx = QueryContext::new(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 5)));
    let resp = engine.resolve(&query, ctx);
    let ttl = resp.answers.first().map_or(0, |r| r.ttl);
    let ips = resp
        .answers
        .iter()
        .filter_map(|r| match r.rdata {
            RData::A(ip) => Some(ip),
            _ => None,
        })
        .collect();
    (ips, ttl)
}

fn build_mesh_cluster_edge_cfg(
    node_id: &str,
    state_dir: std::path::PathBuf,
    enroll_addr: SocketAddr,
    mtls_addr: SocketAddr,
    join_token: String,
    ctrl_ca_pem: String,
) -> EdgeConfig {
    EdgeConfig {
        mode: EdgeMode::Cluster,
        drain_timeout_secs: 2,
        listeners: ListenersConfig {
            http: vec![SocketAddr::from(([127, 0, 0, 1], 0))],
            https: vec![],
        },
        cache: StandaloneCacheConfig {
            enabled: false,
            ..Default::default()
        },
        cluster: Some(ClusterConfig {
            node_id: node_id.to_owned(),
            state_dir,
            enroll_url: format!("https://127.0.0.1:{}", enroll_addr.port()),
            watch_url: format!("https://127.0.0.1:{}", mtls_addr.port()),
            http01_fallback_url: None,
            join_token: Some(join_token),
            join_token_path: None,
            ctrl_ca_pem: Some(ctrl_ca_pem),
            ctrl_ca_path: None,
            snapshot_key_path: None,
            heartbeat_interval_ms: 100,
            metrics_interval_ms: 100,
            waf_audit_flush_interval_ms: 100,
            reconnect_base_delay_ms: 100,
            reconnect_max_delay_ms: 500,
        }),
        admin: AdminConfig {
            listen_addr: Some(SocketAddr::from(([127, 0, 0, 1], 0))),
        },
        mesh: MeshConfig {
            enabled: true,
            node_id: Some(node_id.to_owned()),
            region: Some("lab".to_owned()),
            mode: MeshExecutionMode::Enforce,
            max_relay_hops: 2,
            probe_bind_addr: Some(SocketAddr::from(([127, 0, 0, 1], 0))),
            relay_bind_addr: Some(SocketAddr::from(([127, 0, 0, 1], 0))),
            ..MeshConfig::default()
        },
        ..EdgeConfig::default()
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn stage7_mesh_roster_convergence_ctrl_kill_self_heal_and_gslb_loop() {
    let origin_hits = Arc::new(AtomicUsize::new(0));
    let origin_addr = spawn_origin(Arc::clone(&origin_hits)).await;

    let ctrl_dir = TempDir::new().unwrap();
    let store: Arc<dyn CtrlStore> = Arc::new(
        RedbCtrlStore::open(ctrl_dir.path().join("ctrl.redb"))
            .await
            .unwrap(),
    );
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

    // Seed tenant, upstream pool, and site in WatchHub store.
    let tenant_id = TenantId::new("t-mesh");
    let pool_id = UpstreamPoolId::new("pool-origin");
    store
        .upsert_tenant(TenantConfig {
            certificates: None,
            id: tenant_id.clone(),
            name: "mesh".to_owned(),
            created_at_ms: 1_000,
            enabled: true,
        })
        .await
        .unwrap();
    store
        .upsert_upstream_pool(UpstreamPoolConfig {
            id: pool_id.clone(),
            tenant_id: tenant_id.clone(),
            endpoints: vec![UpstreamEndpoint {
                addr: origin_addr.to_string(),
                weight: 1,
                tls: false,
            }],
            lb_policy: LbPolicy::P2cEwma,
            health_check: HealthCheckConfig {
                enabled: false,
                ..Default::default()
            },
            origin_sni: None,
            origin_mtls: None,
            pqc_strict: false,
        })
        .await
        .unwrap();
    store
        .upsert_site(SiteConfig {
            automatic_https: std::collections::BTreeMap::new(),
            id: SiteId::new("site-cdn"),
            tenant_id: tenant_id.clone(),
            hosts: vec!["cdn.example.com".to_owned()],
            upstream_pool: pool_id.clone(),
            origin_shield: None,
            cache_policy: CachePolicyConfig {
                enabled: false,
                ..Default::default()
            },
            rules: vec![],
            acl: IpAclConfig::default(),
            rate_limit: None,
            url_auth: None,
            compression: CompressionConfig::default(),
            waf: SiteWafBinding {
                mode: WafMode::Off,
                profile_id: None,
                ..Default::default()
            },
            h3_alt_svc: false,
        })
        .await
        .unwrap();

    // Seed DNS zone + GSLB pool via attach_dns_sync_sink -> upsert after initial empty snapshot.
    let dns_engine = Arc::new(AuthoritativeEngine::new(Arc::new(GeoEngine::new())));
    let zone_id = DnsZoneId::new("z-cdn");
    let gslb_pool_id = GslbPoolId::new("gp-cdn");

    let hub = WatchHub::new(
        Arc::clone(&store),
        Arc::clone(&cipher),
        Arc::clone(&ca),
        WatchHubConfig {
            challenge_ack_timeout: Duration::from_secs(2),
            revision_poll_interval: Duration::from_millis(25),
            challenge_quorum: ChallengeQuorumPolicy::AllConnectedOrHttp01Fallback,
            ..WatchHubConfig::default()
        },
    );
    let mesh_dns_updates = Arc::new(AtomicUsize::new(0));
    hub.attach_dns_sync_sink(Arc::new(TestDnsSink {
        engine: Arc::clone(&dns_engine),
        mesh_updates: Arc::clone(&mesh_dns_updates),
    }))
    .await
    .unwrap();
    dns_engine
        .upsert_zone(DnsZoneConfig {
            id: zone_id.clone(),
            tenant_id: tenant_id.clone(),
            origin: "example.com.".to_owned(),
            primary_ns: "ns1.example.com.".to_owned(),
            admin_mbox: "ops.example.com.".to_owned(),
            ns_records: vec!["ns1.example.com.".to_owned()],
            soa_serial: 1,
            refresh_secs: 3600,
            retry_secs: 600,
            expire_secs: 86_400,
            minimum_ttl_secs: 60,
            dnssec_enabled: false,
            enabled: true,
        })
        .unwrap();
    dns_engine
        .upsert_gslb_pool(GslbPoolConfig {
            id: gslb_pool_id.clone(),
            tenant_id: tenant_id.clone(),
            endpoints: vec![
                gslb_ep("pop-tyo", Ipv4Addr::new(198, 51, 100, 1)),
                gslb_ep("pop-sjc", Ipv4Addr::new(198, 51, 100, 2)),
            ],
            backup_pool_id: None,
            max_answers: 1,
            ttl_secs: 60,
            overload_threshold_bps: 9000,
            error_5xx_threshold_bps: 1000,
            fail_open: true,
            health_check: HealthCheckConfig::default(),
        })
        .unwrap();
    dns_engine
        .upsert_record(DnsRecordConfig {
            id: DnsRecordId::new("r-cdn"),
            zone_id,
            tenant_id,
            name: "cdn.example.com.".to_owned(),
            ttl: 60,
            geo_view: None,
            asn_filter: vec![],
            enabled: true,
            data: DnsRecordData::GslbPool {
                pool_id: gslb_pool_id,
                synthesize_https: false,
                https_alpn: vec![],
                https_port: None,
            },
        })
        .unwrap();
    let _watcher = hub.spawn_revision_watcher();

    let tls_id = ca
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
            tls_identity: tls_id,
            mtls_tls_identity: None,
            provider: None,
        },
    )
    .serve()
    .await
    .unwrap();
    let enroll_addr = hub_handle.enroll_addr();
    let mtls_addr = hub_handle.mtls_addr();
    let ctrl_ca_pem = ca.ca_cert_pem().to_owned();

    let mut edges = Vec::new();
    let mut edge_dirs = Vec::new();
    for name in ["pop-tyo", "pop-sjc", "pop-fra", "pop-retired"] {
        let dir = TempDir::new().unwrap();
        let tok = ca
            .issue_join_token(Some(NodeId::new(name)), nozdormu_proto::NodeRole::Edge, 60)
            .await
            .unwrap();
        let cfg = build_mesh_cluster_edge_cfg(
            name,
            dir.path().to_path_buf(),
            enroll_addr,
            mtls_addr,
            tok.raw_token.expose_secret().to_owned(),
            ctrl_ca_pem.clone(),
        );
        let h = EdgeRuntime::start_async(&cfg).await.unwrap();
        assert!(h.mesh_relay().is_some());
        let agent = zilliax::Credentials::current(&dir.path().join("identity"))
            .unwrap()
            .unwrap();
        let peer = zilliax::Credentials::current(&dir.path().join("mesh"))
            .unwrap()
            .unwrap();
        assert_ne!(agent.bundle.key_pem(), peer.bundle.key_pem());
        assert_eq!(peer.identity.profile, zilliax::Profile::Peer);
        assert_eq!(peer.identity.uri, Some(NodeId::new(name).identity_uri()));
        edges.push(h);
        edge_dirs.push(dir);
    }

    // 1. Wait for WatchHub to auto-distribute MeshRosterV1 and P2P probes to converge.
    let retiring = edges.pop().unwrap();
    let tyo_admin = edges[0].admin_addr().unwrap();
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let (st, body) = http_get(tyo_admin, "127.0.0.1", "/mesh/status").await;
        assert_eq!(st, StatusCode::OK);
        let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
        if v["enabled"] == true
            && v["mode"] == "enforce"
            && v["relay_fingerprint"]
                .as_str()
                .is_some_and(|f| f.len() == 64)
            && v["active_peer_links"].as_u64().unwrap_or(0) >= 3
            && mesh_dns_updates.load(Ordering::Relaxed) >= 1
        {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "mesh roster/DNS telemetry did not converge: {v}, dns_updates={}",
            mesh_dns_updates.load(Ordering::Relaxed)
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    // Verify Prometheus exposes nozdormu_mesh_* metrics.
    let tyo = NodeId::new("pop-tyo");
    let fingerprint = || edges[0].mesh_relay().unwrap().certificate().fingerprint;
    let first = fingerprint();
    hub.renew_node_cert(&tyo).await.unwrap();
    tokio::time::timeout(Duration::from_secs(6), async {
        loop {
            let current = fingerprint();
            if current != first
                && hub.current_mesh_roster().await.peers.iter().any(|peer| {
                    peer.node_id == tyo
                        && peer.relay_fingerprint.as_deref() == Some(current.as_str())
                })
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(30)).await;
        }
    })
    .await
    .unwrap();
    let (mst, mbody) = http_get(tyo_admin, "127.0.0.1", "/metrics").await;
    assert_eq!(mst, StatusCode::OK);
    let mtext = String::from_utf8_lossy(&mbody);
    assert!(mtext.contains("nozdormu_mesh_active_relays"));
    assert!(mtext.contains("nozdormu_mesh_reroutes_total"));
    assert!(mtext.contains("nozdormu_mesh_owd_shift_us"));
    assert!(mtext.contains("nozdormu_mesh_data_liveness_saves_total"));

    let retired = NodeId::new("pop-retired");
    let tyo_mesh = edges[0].mesh_engine().unwrap();
    let before = hub.current_mesh_roster().await;
    assert_eq!(before.peers.len(), 4);
    let certificate = store
        .get_node(&retired)
        .await
        .unwrap()
        .unwrap()
        .certificate_fingerprint
        .unwrap();
    retiring.shutdown().await;
    tokio::time::timeout(Duration::from_secs(2), async {
        while hub.is_node_connected(&retired).await {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap();
    assert!(tyo_mesh.peer_relay_addr(&retired).is_some());
    store
        .update_node(
            &retired,
            nozdormu_ctrl_store::NodeUpdate::Revoke {
                fingerprint: certificate,
            },
        )
        .await
        .unwrap();
    tokio::time::timeout(Duration::from_secs(3), async {
        while tyo_mesh.peer_relay_addr(&retired).is_some() {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("offline revocation must reach other relays");
    let after = hub.current_mesh_roster().await;
    assert!(after.generation > before.generation);
    assert_ne!(after.cluster_secret, before.cluster_secret);
    assert_eq!(after.peers.len(), 3);
    hub_handle.shutdown().await;
    tokio::time::sleep(Duration::from_millis(600)).await;
    assert!(!hub.is_node_connected(&tyo).await);

    // 3. Break ONLY pop-tyo's direct origin leg (closed port), keeping pop-sjc/pop-fra healthy.
    let broken_cfg = EdgeUpstreamPoolConfig {
        id: pool_id.clone(),
        endpoints: vec![UpstreamEndpoint {
            addr: "127.0.0.1:9".to_owned(),
            weight: 1,
            tls: false,
        }],
        lb_policy: LbPolicy::P2cEwma,
        health_check: HealthCheckConfig {
            enabled: false,
            ..Default::default()
        },
        origin_sni: None,
        origin_mtls: None,
        pqc_strict: false,
    };
    let start_heal = Instant::now();
    edges[0].upstreams().reload(&[broken_cfg]).unwrap();
    let tyo_pool = edges[0].upstreams().get(&pool_id).unwrap();
    // Mark local endpoint unhealthy immediately so OriginLegsCallback sees direct failure.
    tyo_pool.record_endpoint_probe_for_test("127.0.0.1:9", false);
    tyo_pool.record_endpoint_probe_for_test("127.0.0.1:9", false);
    tyo_pool.record_endpoint_probe_for_test("127.0.0.1:9", false);

    // Verify pure P2P self-heal reroutes pop-tyo in < 300 ms while WatchHub is dead!
    let tyo_eng = edges[0].mesh_engine().unwrap();
    let mut healed_ms = None;
    while start_heal.elapsed() < Duration::from_millis(300) {
        let rt = tyo_eng.route_table();
        if rt
            .lookup_enforced(&pool_id, nozdormu_proto::MeshRouteColor::Download)
            .is_some()
        {
            healed_ms = Some(start_heal.elapsed().as_millis());
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let elapsed_ms =
        healed_ms.expect("pop-tyo must self-heal via P2P in < 300 ms while ctrl is dead");
    eprintln!("stage7 self-heal reroute latency (ctrl dead): {elapsed_ms} ms");

    let tyo_http = edges[0].http_addrs()[0];
    let (status, body) = http_get(tyo_http, "cdn.example.com", "/hello").await;
    assert_eq!(
        status,
        StatusCode::OK,
        "relayed GET must succeed with 200 OK"
    );
    assert_eq!(body.as_ref(), b"origin-ok");
    let relayed_total: u64 = edges[1..]
        .iter()
        .filter_map(EdgeServerHandle::mesh_relay)
        .map(nozdormu_mesh_te::MeshQuicRelay::total_l7_relayed)
        .sum();
    assert!(
        relayed_total >= 1,
        "at least one sibling PoP must have relayed pop-tyo's GET over windlord QUIC"
    );

    // 4. Verify GSLB closed-loop signaling on AuthoritativeEngine.
    dns_engine.apply_mesh_gslb_health(MeshGslbHealthSnapshotV1 {
        timestamp_ms: 100,
        nodes: vec![
            MeshGslbNodeHealthDto {
                node_id: NodeId::new("pop-tyo"),
                relay_rescued: true,
                all_egress_isolated: false,
                effective_origin_cost_ms: 25,
                bottleneck_bw_kbps: 100_000,
                egress_cong_q16: 0,
            },
            MeshGslbNodeHealthDto {
                node_id: NodeId::new("pop-sjc"),
                relay_rescued: false,
                all_egress_isolated: false,
                effective_origin_cost_ms: 25,
                bottleneck_bw_kbps: 100_000,
                egress_cong_q16: 50_000,
            },
        ],
    });
    assert_eq!(
        dns_query_a(&dns_engine).0,
        vec![Ipv4Addr::new(198, 51, 100, 1)],
        "relay-rescued pop-tyo must stay alive"
    );

    dns_engine.apply_mesh_gslb_health(MeshGslbHealthSnapshotV1 {
        timestamp_ms: 101,
        nodes: vec![
            MeshGslbNodeHealthDto {
                node_id: NodeId::new("pop-tyo"),
                relay_rescued: false,
                all_egress_isolated: true,
                effective_origin_cost_ms: 0,
                bottleneck_bw_kbps: 0,
                egress_cong_q16: 0,
            },
            MeshGslbNodeHealthDto {
                node_id: NodeId::new("pop-sjc"),
                relay_rescued: false,
                all_egress_isolated: false,
                effective_origin_cost_ms: 10,
                bottleneck_bw_kbps: 100_000,
                egress_cong_q16: 0,
            },
        ],
    });
    assert_eq!(
        dns_query_a(&dns_engine).0,
        vec![Ipv4Addr::new(198, 51, 100, 2)],
        "isolated pop-tyo must drain to pop-sjc"
    );

    dns_engine.apply_mesh_gslb_health(MeshGslbHealthSnapshotV1 {
        timestamp_ms: 102,
        nodes: vec![
            MeshGslbNodeHealthDto {
                node_id: NodeId::new("pop-tyo"),
                relay_rescued: false,
                all_egress_isolated: true,
                effective_origin_cost_ms: 0,
                bottleneck_bw_kbps: 0,
                egress_cong_q16: 0,
            },
            MeshGslbNodeHealthDto {
                node_id: NodeId::new("pop-sjc"),
                relay_rescued: false,
                all_egress_isolated: true,
                effective_origin_cost_ms: 0,
                bottleneck_bw_kbps: 0,
                egress_cong_q16: 0,
            },
        ],
    });
    let (fo_ips, fo_ttl) = dns_query_a(&dns_engine);
    assert!(!fo_ips.is_empty(), "fail_open must return VIPs");
    assert!(fo_ttl <= 15, "fail_open TTL must be <= 15s");

    for e in edges {
        e.shutdown().await;
    }
}

#[tokio::test]
async fn stage7_mesh_external_pem_reload_keeps_last_valid_peer_generation() {
    use nozdormu_node::CredentialKind;
    use time::OffsetDateTime;
    use zilliax::{Algorithm, Authority};
    let now = OffsetDateTime::now_utc();
    let ca = Authority::generate("peers", Algorithm::P256, now).unwrap();
    let id = CredentialKind::MeshPeer
        .identity(&NodeId::new("a"), Algorithm::P256)
        .unwrap();
    let active = ca.issuer.issue(&id, now).unwrap();
    let next = ca.issuer.issue(&id, now).unwrap();
    let dir = TempDir::new().unwrap();
    let cert = dir.path().join("chain.pem");
    let key = dir.path().join("key.pem");
    std::fs::write(&cert, active.chain.pem()).unwrap();
    std::fs::write(&key, active.key_pem()).unwrap();
    let mut config: EdgeConfig =
        toml::from_str("[listeners]\nhttp=['127.0.0.1:0']\nhttps=[]").unwrap();
    config.mesh = MeshConfig {
        enabled: true,
        node_id: Some("b".into()),
        relay_bind_addr: Some("127.0.0.1:0".parse().unwrap()),
        probe_bind_addr: Some("127.0.0.1:0".parse().unwrap()),
        ca_pem: Some(ca.root_pem().to_owned()),
        cert_path: Some(cert.clone()),
        key_path: Some(key.clone()),
        ..MeshConfig::default()
    };
    assert!(config.validate_check().is_err());
    config.mesh.node_id = Some("a".into());
    config.validate_check().unwrap();
    let edge = EdgeRuntime::start_async(&config).await.unwrap();
    let relay = edge.mesh_relay().unwrap();
    let endpoint = relay.local_addr();
    std::fs::write(&cert, next.chain.pem()).unwrap();
    tokio::time::sleep(Duration::from_millis(1250)).await;
    assert_eq!(relay.certificate(), active.chain.info().unwrap());
    std::fs::write(&key, next.key_pem()).unwrap();
    let expected = next.chain.info().unwrap();
    tokio::time::timeout(Duration::from_secs(3), async {
        while relay.certificate() != expected {
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .unwrap();
    assert_eq!(relay.local_addr(), endpoint);
    edge.shutdown().await;
}
