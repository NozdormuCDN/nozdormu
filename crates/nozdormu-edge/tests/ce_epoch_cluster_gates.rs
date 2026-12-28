#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::too_many_lines,
    clippy::similar_names
)]
//! Real integration gates for `CE-05` (`ProxyPipeline` Range sharing isolation),
//! `CE-08` (`Ctrl` mid-compaction crash recovery), and `CE-11` (post-restart HTTP body + SHA-256
//! + `origin_delta == 0` idempotency).

use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

use aws_lc_rs::digest::{SHA256, digest};
use bytes::Bytes;
use http::header::{
    ACCEPT_RANGES, CACHE_CONTROL, CONTENT_LENGTH, CONTENT_RANGE, CONTENT_TYPE, HOST, RANGE,
};
use http::{Method, Request, Response, StatusCode};
use http_body_util::{BodyExt as _, Empty, Full};
use hyper::body::Incoming;
use hyper::client::conn::http1;
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto;
use nozdormu_ctrl_hub::{
    ChallengeQuorumPolicy, HubServer, HubServerConfig, HubTlsIdentity, WatchHub, WatchHubConfig,
};
use nozdormu_ctrl_pki::{ClusterCa, ClusterCaConfig};
use nozdormu_ctrl_store::{CtrlStore, EnvelopeCipher, RedbCtrlStore, SecretAad, now_unix_ms};
use nozdormu_edge::{
    ClusterConfig, EdgeAccessLogConfig, EdgeConfig, EdgeMode, EdgeRuntime, ListenersConfig,
    StandaloneCacheConfig,
};
use nozdormu_edge_cache::{CacheConfig, CacheEngine, L2AdmissionPolicy, X_CACHE_HEADER};
use nozdormu_edge_proxy::{ConnContext, IngressProtocol, ProxyPipeline, SiteTable};
use nozdormu_edge_tls::{SniCertRouter, TlsIngressState};
use nozdormu_edge_upstream::{UpstreamPoolManager, empty_body};
use nozdormu_edge_waf::WafProfilePool;
use nozdormu_proto::{
    CachePolicyConfig, CompressionConfig, EdgeSiteConfig, EdgeUpstreamPoolConfig,
    HealthCheckConfig, IpAclConfig, LbPolicy, NodeId, PurgeKind, PurgeMode, PurgeRequest, Revision,
    SecretText, SiteConfig, SiteId, SiteWafBinding, TenantConfig, TenantId, UpstreamEndpoint,
    UpstreamPoolConfig, UpstreamPoolId,
};
use rcgen::{
    CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair,
    KeyUsagePurpose, PKCS_ML_DSA_65,
};
use tempfile::TempDir;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Notify;
use zeroize::Zeroizing;

#[tokio::test]
async fn ce05_proxy_pipeline_range_sharing_epoch_isolation() {
    // 8 KiB deterministic payloads ("OLD..." vs "NEW...") served via 206 Partial Content!
    let old_payload = vec![b'O'; 8192];
    let new_payload = vec![b'N'; 8192];

    let req1_entered = Arc::new(Notify::new());
    let req1_release = Arc::new(Notify::new());
    let serve_new_epoch = Arc::new(AtomicBool::new(false));
    let origin_hits = Arc::new(AtomicUsize::new(0));

    let entered_srv = Arc::clone(&req1_entered);
    let release_srv = Arc::clone(&req1_release);
    let serve_new_srv = Arc::clone(&serve_new_epoch);
    let hits_srv = Arc::clone(&origin_hits);
    let old_srv = old_payload.clone();
    let new_srv = new_payload.clone();

    let origin_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin_addr = origin_listener.local_addr().unwrap();
    tokio::spawn(async move {
        let server = auto::Builder::new(TokioExecutor::new());
        while let Ok((stream, _)) = origin_listener.accept().await {
            let entered = Arc::clone(&entered_srv);
            let release = Arc::clone(&release_srv);
            let serve_new = Arc::clone(&serve_new_srv);
            let hits = Arc::clone(&hits_srv);
            let old_b = old_srv.clone();
            let new_b = new_srv.clone();
            let server = server.clone();
            tokio::spawn(async move {
                let svc = service_fn(move |req: Request<Incoming>| {
                    let entered = Arc::clone(&entered);
                    let release = Arc::clone(&release);
                    let serve_new = Arc::clone(&serve_new);
                    let hits = Arc::clone(&hits);
                    let old_b = old_b.clone();
                    let new_b = new_b.clone();
                    async move {
                        let hit_idx = hits.fetch_add(1, Ordering::SeqCst) + 1;
                        let is_first = hit_idx == 1;
                        if is_first {
                            entered.notify_waiters();
                            release.notified().await;
                        }
                        let src = if !is_first && serve_new.load(Ordering::Acquire) {
                            &new_b
                        } else {
                            &old_b
                        };
                        let range_hdr = req
                            .headers()
                            .get(RANGE)
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or("bytes=0-8191");
                        let (start, end) = if let Some(spec) = range_hdr.strip_prefix("bytes=") {
                            let mut parts = spec.splitn(2, '-');
                            let s: usize = parts.next().unwrap().parse().unwrap();
                            let e: usize = parts.next().unwrap().parse().unwrap();
                            (s, e.min(src.len() - 1))
                        } else {
                            (0, src.len() - 1)
                        };
                        let slice = Bytes::copy_from_slice(&src[start..=end]);
                        Ok::<_, Infallible>(
                            Response::builder()
                                .status(StatusCode::PARTIAL_CONTENT)
                                .header(ACCEPT_RANGES, "bytes")
                                .header(CONTENT_RANGE, format!("bytes {start}-{end}/{}", src.len()))
                                .header(CONTENT_LENGTH, slice.len())
                                .header(CACHE_CONTROL, "public, max-age=120")
                                .body(Full::new(slice))
                                .unwrap(),
                        )
                    }
                });
                let _ = server.serve_connection(TokioIo::new(stream), svc).await;
            });
        }
    });

    let upstreams = Arc::new(UpstreamPoolManager::new());
    upstreams.publish(
        UpstreamPoolManager::from_configs(&[EdgeUpstreamPoolConfig {
            id: UpstreamPoolId::new("u-range"),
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
        }])
        .unwrap(),
    );
    let tls_state = Arc::new(TlsIngressState::new(Arc::new(SniCertRouter::new())).unwrap());
    let cache = Arc::new(
        CacheEngine::open(CacheConfig {
            enabled: true,
            l1_max_bytes: 512 * 1024,
            chunk_size: 4096,
            ..CacheConfig::default()
        })
        .unwrap(),
    );
    assert!(cache.advance_cache_epoch(1, 1).unwrap());
    let pipeline = Arc::new(
        ProxyPipeline::new(upstreams, tls_state.challenges().clone())
            .with_cache(Arc::clone(&cache))
            .with_waf_pool(Arc::new(WafProfilePool::new())),
    );
    pipeline.reload_sites(SiteTable::from_sites(&[EdgeSiteConfig {
        automatic_https: std::collections::BTreeMap::new(),
        id: SiteId::new("s-range"),
        tenant_id: TenantId::new("t-range"),
        hosts: vec!["range.example.test".to_owned()],
        upstream_pool: UpstreamPoolId::new("u-range"),
        origin_shield: None,
        h3_alt_svc: false,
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
        waf: SiteWafBinding::default(),
    }]));

    let conn_ctx = ConnContext {
        client_addr: SocketAddr::from(([127, 0, 0, 1], 40001)),
        local_addr: SocketAddr::from(([127, 0, 0, 1], 80)),
        is_tls: false,
        tls_sni: None,
        protocol: IngressProtocol::Http1,
    };

    // Request 1 starts Range 0..=4095 at cache_epoch=1, blocking at origin.
    let p1 = Arc::clone(&pipeline);
    let c1 = conn_ctx.clone();
    let f1 = tokio::spawn(async move {
        let req = Request::builder()
            .method(Method::GET)
            .uri("/range.bin")
            .header(HOST, "range.example.test")
            .header(RANGE, "bytes=0-4095")
            .body(empty_body())
            .unwrap();
        let resp = p1.handle(req, &c1).await;
        let status = resp.status();
        let body = resp.into_body().collect().await.unwrap().to_bytes();
        (status, body)
    });

    tokio::time::timeout(Duration::from_secs(3), req1_entered.notified())
        .await
        .expect("req1 entered origin");

    // Advance cache_epoch=2 mid-flight and switch origin payload to "NEW"!
    serve_new_epoch.store(true, Ordering::Release);
    assert!(cache.advance_cache_epoch(2, 1).unwrap());

    // Request 2 at epoch=2 MUST NOT join Request 1's ReadWatcher & MUST fetch NEW epoch bytes!
    let req2 = Request::builder()
        .method(Method::GET)
        .uri("/range.bin")
        .header(HOST, "range.example.test")
        .header(RANGE, "bytes=0-4095")
        .body(empty_body())
        .unwrap();
    let resp2 = pipeline.handle(req2, &conn_ctx).await;
    assert!(resp2.status() == StatusCode::PARTIAL_CONTENT || resp2.status() == StatusCode::OK);
    let b2 = resp2.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(&b2[..], &new_payload[0..4096]);

    // Release Request 1 -> its old-epoch fill MUST NOT overwrite epoch 2 cache!
    req1_release.notify_waiters();
    let (_st1, _b1) = f1.await.unwrap();

    // Verify subsequent Range HIT serves NEW epoch bytes, NEVER OLD!
    let hits_before = origin_hits.load(Ordering::SeqCst);
    let req3 = Request::builder()
        .method(Method::GET)
        .uri("/range.bin")
        .header(HOST, "range.example.test")
        .header(RANGE, "bytes=0-4095")
        .body(empty_body())
        .unwrap();
    let resp3 = pipeline.handle(req3, &conn_ctx).await;
    assert_eq!(resp3.headers().get(X_CACHE_HEADER).unwrap(), "HIT");
    let b3 = resp3.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(&b3[..], &new_payload[0..4096]);
    assert_eq!(origin_hits.load(Ordering::SeqCst), hits_before);
}

#[tokio::test]
async fn ce08_ctrl_mid_compaction_crash_recovery_and_l2_fence() {
    let dir = TempDir::new().unwrap();
    let db_path = dir.path().join("ctrl_ce08.redb");

    // Step 1: Populate purges and record confirmed cache_epoch on node-ce08, then compact!
    {
        let store = RedbCtrlStore::open(&db_path).await.unwrap();
        store.set_migration_committed(true).await.unwrap();
        let node = NodeId::new("node-ce08");
        let mig_init = store.get_migration_state().await.unwrap();
        store
            .record_node_cache_epoch_ack(&node, mig_init.cache_epoch)
            .await
            .unwrap();
        let p1_rev = store
            .record_purge(PurgeRequest {
                id: 101,
                site_id: SiteId::new("s-ce08"),
                kind: PurgeKind::ExactUrl("/old-a".to_owned()),
                mode: PurgeMode::Delete,
                issued_at_ms: now_unix_ms(),
            })
            .await
            .unwrap();
        let _p2_rev = store
            .record_purge(PurgeRequest {
                id: 102,
                site_id: SiteId::new("s-ce08"),
                kind: PurgeKind::ExactUrl("/keep-b".to_owned()),
                mode: PurgeMode::Delete,
                issued_at_ms: now_unix_ms(),
            })
            .await
            .unwrap();

        // Advance & compact purges strictly older than keep_from_rev
        let (removed, mig) = store
            .compact_purge_history_with_epoch_gate(Revision::new(p1_rev.as_u64() + 1), true)
            .await
            .unwrap();
        assert!(removed >= 1);
        assert!(mig.cache_epoch >= 2);
        assert!(mig.earliest_valid_cache_epoch >= mig.cache_epoch);
    }

    // Step 2: Simulate immediate Ctrl crash & reopen RedbCtrlStore -> monotonic epoch state preserved!
    let reopened = RedbCtrlStore::open(&db_path).await.unwrap();
    let mig2 = reopened.get_migration_state().await.unwrap();
    assert!(mig2.cache_epoch >= 2);
    assert!(mig2.earliest_valid_cache_epoch >= 2);
    // An offline edge L2 volume still stamped with stale epoch 1 is fenced & sealed cleanly!
    let l2_dir = dir.path().join("edge_l2_stale");
    {
        let e1 = CacheEngine::open(CacheConfig {
            enabled: true,
            cache_dir: Some(l2_dir.clone()),
            l2_region_size_bytes: 65536,
            l2_max_total_bytes: 1024 * 1024,
            l2_write_buffer_bytes: 4096,
            l2_admission: L2AdmissionPolicy::Always,
            enforce_l2_epoch_proof: true,
            ..CacheConfig::default()
        })
        .unwrap();
        assert!(e1.verify_or_reset_l2_epoch(1, 1, true).unwrap());
        e1.flush_and_checkpoint().unwrap();
    }
    let e2 = CacheEngine::open(CacheConfig {
        enabled: true,
        cache_dir: Some(l2_dir),
        l2_region_size_bytes: 65536,
        l2_max_total_bytes: 1024 * 1024,
        l2_write_buffer_bytes: 4096,
        l2_admission: L2AdmissionPolicy::Always,
        enforce_l2_epoch_proof: true,
        ..CacheConfig::default()
    })
    .unwrap();
    assert!(
        !e2.verify_or_reset_l2_epoch(mig2.cache_epoch, mig2.earliest_valid_cache_epoch, true)
            .unwrap()
    );
}

#[tokio::test]
async fn ce11_post_restart_http_body_sha256_and_origin_delta_idempotency() {
    let dir = TempDir::new().unwrap();
    let store: Arc<dyn CtrlStore> = Arc::new(
        RedbCtrlStore::open(dir.path().join("ctrl_ce11.redb"))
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

    // 8 KiB deterministic payload
    let payload: Vec<u8> = (0..8192u32)
        .map(|i| u8::try_from((i * 13 + 7) & 0xff).unwrap())
        .collect();
    let expected_sha256 = digest(&SHA256, &payload);
    let payload_srv = Bytes::from(payload.clone());
    let origin_hits = Arc::new(AtomicUsize::new(0));
    let hits_srv = Arc::clone(&origin_hits);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin_addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let server = auto::Builder::new(TokioExecutor::new());
        while let Ok((stream, _)) = listener.accept().await {
            let body = payload_srv.clone();
            let hits = Arc::clone(&hits_srv);
            let server = server.clone();
            tokio::spawn(async move {
                let svc = service_fn(move |_req: Request<Incoming>| {
                    let body = body.clone();
                    let hits = Arc::clone(&hits);
                    async move {
                        hits.fetch_add(1, Ordering::SeqCst);
                        Ok::<_, Infallible>(
                            Response::builder()
                                .status(StatusCode::OK)
                                .header(CONTENT_TYPE, "application/octet-stream")
                                .header(CONTENT_LENGTH, body.len())
                                .header(CACHE_CONTROL, "public, max-age=120")
                                .body(Full::new(body))
                                .unwrap(),
                        )
                    }
                });
                let _ = server.serve_connection(TokioIo::new(stream), svc).await;
            });
        }
    });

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
    let ca_state = store.get_cluster_ca().await.unwrap().unwrap();
    let ca_key_secret = cipher
        .open_text(SecretAad::cluster_ca(), &ca_state.encrypted_ca_key)
        .unwrap();
    let ca_key = KeyPair::from_pem(ca_key_secret.expose_secret()).unwrap();
    let issuer = Issuer::from_ca_cert_pem(&ca_state.ca_cert_pem, ca_key).unwrap();
    let leaf_key = Zeroizing::new(KeyPair::generate_for(&PKCS_ML_DSA_65).unwrap());
    let mut params =
        CertificateParams::new(vec!["localhost".to_owned(), "127.0.0.1".to_owned()]).unwrap();
    params.distinguished_name = DistinguishedName::new();
    params
        .distinguished_name
        .push(DnType::CommonName, "nozdormu-ctrl-hub");
    params.is_ca = IsCa::NoCa;
    params.key_usages = vec![
        KeyUsagePurpose::DigitalSignature,
        KeyUsagePurpose::KeyEncipherment,
    ];
    params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    let leaf_cert = params.signed_by(&*leaf_key, &issuer).unwrap();
    let tls_identity = HubTlsIdentity::from_pem(
        format!("{}\n{}", leaf_cert.pem(), ca_state.ca_cert_pem),
        SecretText::new(leaf_key.serialize_pem()),
    );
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

    store
        .upsert_tenant(TenantConfig {
            certificates: None,
            id: TenantId::new("t-ce11"),
            name: "CE11".to_owned(),
            enabled: true,
            created_at_ms: 1_000,
        })
        .await
        .unwrap();
    store
        .upsert_upstream_pool(UpstreamPoolConfig {
            id: UpstreamPoolId::new("u-ce11"),
            tenant_id: TenantId::new("t-ce11"),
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
    store
        .upsert_site(SiteConfig {
            automatic_https: std::collections::BTreeMap::new(),
            id: SiteId::new("s-ce11"),
            tenant_id: TenantId::new("t-ce11"),
            hosts: vec!["ce11.example.test".to_owned()],
            upstream_pool: UpstreamPoolId::new("u-ce11"),
            origin_shield: None,
            h3_alt_svc: false,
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
            waf: SiteWafBinding::default(),
        })
        .await
        .unwrap();

    store.set_migration_committed(true).await.unwrap();
    let state_dir = dir.path().join("edge_state");
    let l2_dir = dir.path().join("edge_l2");
    let join_tok = ca
        .issue_join_token(
            Some(NodeId::new("node-ce11")),
            nozdormu_proto::NodeRole::Edge,
            300,
        )
        .await
        .unwrap()
        .raw_token
        .expose_secret()
        .to_owned();

    let make_cfg = |tok: Option<String>| EdgeConfig {
        mode: EdgeMode::Cluster,
        drain_timeout_secs: 2,
        listeners: ListenersConfig {
            http: vec![SocketAddr::from(([127, 0, 0, 1], 0))],
            https: vec![SocketAddr::from(([127, 0, 0, 1], 0))],
        },
        cache: StandaloneCacheConfig {
            enabled: true,
            cache_dir: Some(l2_dir.clone()),
            l1_max_bytes: 256 * 1024,
            l2_max_total_bytes: 2 * 1024 * 1024,
            l2_region_size_bytes: 65536,
            l2_write_buffer_bytes: 4096,
            l2_admit_always: true,
            ..Default::default()
        },
        cluster: Some(ClusterConfig {
            node_id: "node-ce11".to_owned(),
            state_dir: state_dir.clone(),
            enroll_url: format!("https://127.0.0.1:{}", hub_handle.enroll_addr().port()),
            watch_url: format!("https://127.0.0.1:{}", hub_handle.mtls_addr().port()),
            http01_fallback_url: None,
            join_token: tok,
            join_token_path: None,
            ctrl_ca_pem: Some(ca_state.ca_cert_pem.clone()),
            ctrl_ca_path: None,
            snapshot_key_path: None,
            heartbeat_interval_ms: 100,
            metrics_interval_ms: 100,
            waf_audit_flush_interval_ms: 100,
            reconnect_base_delay_ms: 50,
            reconnect_max_delay_ms: 200,
        }),
        access_log: EdgeAccessLogConfig {
            enabled: false,
            ..Default::default()
        },
        ..EdgeConfig::default()
    };

    let fetch_http = |addr: SocketAddr| async move {
        let tcp = TcpStream::connect(addr).await.unwrap();
        let (mut sender, conn) = http1::handshake(TokioIo::new(tcp)).await.unwrap();
        tokio::spawn(async move {
            let _ = conn.await;
        });
        let req = Request::builder()
            .method(Method::GET)
            .uri("/payload.bin")
            .header(HOST, "ce11.example.test")
            .body(Empty::<Bytes>::new())
            .unwrap();
        let resp = sender.send_request(req).await.unwrap();
        let status = resp.status();
        let x_cache = resp
            .headers()
            .get(X_CACHE_HEADER)
            .map(|v| v.to_str().unwrap().to_owned());
        let body = resp.into_body().collect().await.unwrap().to_bytes();
        (status, x_cache, body)
    };

    // Run 1: Warm L1+L2 from origin, flush L2 checkpoints on clean shutdown.
    {
        let cfg1 = make_cfg(Some(join_tok));
        let rt1 = EdgeRuntime::start_async(&cfg1).await.unwrap();
        let agent1 = rt1.agent().unwrap();
        let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
        while agent1.applied_rev().as_u64() < 1 {
            assert!(tokio::time::Instant::now() < deadline);
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        let addr1 = rt1.http_addrs()[0];
        let (st, xc, body1) = fetch_http(addr1).await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(xc.as_deref(), Some("MISS"));
        assert_eq!(digest(&SHA256, &body1).as_ref(), expected_sha256.as_ref());
        assert_eq!(origin_hits.load(Ordering::SeqCst), 1);
        rt1.shutdown().await;
    }

    // Run 2: Post-restart with matching Ctrl cache_epoch range proof -> L2 HIT, exact SHA-256, origin_delta == 0!
    {
        let cfg2 = make_cfg(None);
        let rt2 = EdgeRuntime::start_async(&cfg2).await.unwrap();
        let agent2 = rt2.agent().unwrap();
        let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
        while !agent2.is_connected()
            || agent2.applied_rev().as_u64() < 1
            || !rt2.cache().is_l2_epoch_verified()
        {
            assert!(tokio::time::Instant::now() < deadline);
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        let addr2 = rt2.http_addrs()[0];
        let hits_before = origin_hits.load(Ordering::SeqCst);
        for _ in 0..2 {
            let (st, xc, body2) = fetch_http(addr2).await;
            assert_eq!(st, StatusCode::OK);
            assert_eq!(xc.as_deref(), Some("HIT"));
            assert_eq!(digest(&SHA256, &body2).as_ref(), expected_sha256.as_ref());
            assert_eq!(
                origin_hits.load(Ordering::SeqCst) - hits_before,
                0,
                "CE-11: post-restart L2 HIT must be idempotent with origin_delta == 0"
            );
        }
        rt2.shutdown().await;
    }

    hub_handle.shutdown().await;
}
