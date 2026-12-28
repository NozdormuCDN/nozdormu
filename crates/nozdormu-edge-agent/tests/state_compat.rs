//! Cross-process fixture for G4.2. The driver supplies a disposable working directory,
//! a loopback origin and one stage per process. Never start from a daemon state directory.
#![allow(
    clippy::unwrap_used,
    clippy::too_many_lines,
    clippy::disallowed_methods
)]

use std::fs;
use std::path::Path;
use std::sync::Arc;

use aws_lc_rs::digest::{SHA256, digest};
use bytes::Bytes;
use http::header::{CONTENT_LENGTH, CONTENT_RANGE, HOST, RANGE};
use http::{HeaderMap, Request, StatusCode};
use http_body_util::BodyExt as _;
use nozdormu_edge_agent::{ClusterStateApplier, SnapshotCipher};
use nozdormu_edge_cache::{
    CacheConfig, CacheEngine, CacheKey, ChunkKey, InvalidationState, L2AdmissionPolicy, PrimaryKey,
    VarianceKey, X_CACHE_HEADER, build_object_meta, unix_now_ms,
};
use nozdormu_edge_proxy::{ConnContext, IngressProtocol, ProxyPipeline};
use nozdormu_edge_tls::{SniCertRouter, TlsIngressState};
use nozdormu_edge_upstream::{UpstreamPoolManager, empty_body};
use nozdormu_edge_waf::WafProfilePool;
use nozdormu_proto::{
    CachePolicyConfig, CompressionConfig, EdgeClusterSnapshot, EdgeConfigDeltaOp,
    EdgeRevisionEvent, EdgeSiteConfig, EdgeUpstreamPoolConfig, HealthCheckConfig, IpAclConfig,
    LbPolicy, PurgeKind, PurgeMode, PurgeRequest, Revision, SiteId, SiteWafBinding, TenantId,
    UpstreamEndpoint, UpstreamPoolId,
};
use serde_json::json;

const HOSTNAME: &str = "fixture.invalid";
const SIZE: usize = 4096;
const LEN: usize = SIZE * 2 + 37;
const START: usize = SIZE - 3;
const END: usize = SIZE * 2 + 11;

fn purge(n: u8) -> PurgeRequest {
    PurgeRequest {
        id: u64::from(n),
        site_id: SiteId::new("fixture"),
        kind: PurgeKind::ExactUrl(format!("/old/{n}")),
        mode: if n == 2 {
            PurgeMode::Expire
        } else {
            PurgeMode::Delete
        },
        issued_at_ms: 1000 + u64::from(n),
    }
}

fn snapshot(n: u8, port: u16) -> EdgeClusterSnapshot {
    let pool = UpstreamPoolId::new("local");
    EdgeClusterSnapshot {
        revision: Revision::new(10 + 2 * u64::from(n)),
        sites: vec![EdgeSiteConfig {
            automatic_https: std::collections::BTreeMap::new(),
            id: SiteId::new("fixture"),
            tenant_id: TenantId::new("test"),
            hosts: vec![HOSTNAME.into()],
            upstream_pool: pool.clone(),
            origin_shield: None,
            cache_policy: CachePolicyConfig {
                default_ttl_secs: if n == 2 { 300 } else { 600 },
                ..Default::default()
            },
            rules: vec![],
            acl: IpAclConfig::default(),
            rate_limit: None,
            url_auth: None,
            compression: CompressionConfig::default(),
            waf: SiteWafBinding::default(),
            h3_alt_svc: false,
        }],
        upstreams: vec![EdgeUpstreamPoolConfig {
            id: pool,
            endpoints: vec![UpstreamEndpoint {
                addr: format!("127.0.0.1:{port}"),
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
        }],
        waf_profiles: vec![],
        certificates: vec![],
        purge_watermarks: (1..=n).map(purge).collect(),
        node_auth_epoch: 4,
    }
}

fn key(path: &str) -> CacheKey {
    CacheKey::new(
        PrimaryKey::compute("fixture", "GET", "http", HOSTNAME, path),
        VarianceKey::NONE,
    )
}

fn payload(n: u8) -> Bytes {
    (0..LEN)
        .map(|i| u8::try_from((i * 17 + i / SIZE + usize::from(n)) % 251).unwrap())
        .collect()
}

fn store(cache: &CacheEngine, path: &str, body: &Bytes, created_ms: u64) {
    let mut meta = build_object_meta(
        key(path),
        "fixture",
        path,
        StatusCode::OK,
        &HeaderMap::new(),
        &CachePolicyConfig::default(),
        None,
        vec![],
        Some(body.len() as u64),
        4096,
        created_ms,
        cache.next_seq(),
    );
    for (i, chunk) in body.chunks(SIZE).enumerate() {
        let index = u32::try_from(i).unwrap();
        cache.put_chunk(
            ChunkKey::new(key(path), index),
            Bytes::copy_from_slice(chunk),
        );
        meta.mark_chunk(index);
    }
    cache.put_meta(meta);
}

async fn range(proxy: &ProxyPipeline, n: u8) -> String {
    let (status, data) = request(proxy, &format!("/media/{n}"), true).await;
    assert_eq!(status, "HIT");
    assert_eq!(data.as_ref(), &payload(n)[START..=END]);
    range_digest(&data)
}

async fn request(proxy: &ProxyPipeline, path: &str, partial: bool) -> (String, Bytes) {
    let addr = ([127, 0, 0, 1], 40001).into();
    let ctx = ConnContext {
        client_addr: addr,
        local_addr: addr,
        is_tls: false,
        tls_sni: None,
        protocol: IngressProtocol::Http1,
    };
    let mut req = Request::builder().uri(path).header(HOST, HOSTNAME);
    if partial {
        req = req.header(RANGE, format!("bytes={START}-{END}"));
    }
    let resp = proxy.handle(req.body(empty_body()).unwrap(), &ctx).await;
    let status = resp.headers()[X_CACHE_HEADER].to_str().unwrap().to_owned();
    if partial {
        assert_eq!(resp.status(), StatusCode::PARTIAL_CONTENT);
        assert_eq!(
            resp.headers()[CONTENT_RANGE],
            format!("bytes {START}-{END}/{LEN}")
        );
        assert_eq!(
            resp.headers()[CONTENT_LENGTH],
            (END - START + 1).to_string()
        );
    } else {
        assert_eq!(resp.status(), StatusCode::OK);
        assert!(!resp.headers().contains_key(CONTENT_RANGE));
        assert_eq!(resp.headers()[CONTENT_LENGTH], LEN.to_string());
    }
    let data = resp.into_body().collect().await.unwrap().to_bytes();
    (status, data)
}

fn range_digest(data: &[u8]) -> String {
    digest(&SHA256, data)
        .as_ref()
        .iter()
        .fold(String::new(), |mut out, b| {
            use std::fmt::Write as _;
            write!(out, "{b:02x}").unwrap();
            out
        })
}

struct Fixture {
    agent: ClusterStateApplier,
    cache: Arc<CacheEngine>,
    proxy: Arc<ProxyPipeline>,
    cipher: Arc<SnapshotCipher>,
    port: u16,
}

impl Fixture {
    fn open(root: &Path, port: u16) -> (Self, Arc<TlsIngressState>) {
        let cipher = Arc::new(
            SnapshotCipher::load_or_generate_for_snapshot(
                &root.join("snapshot.key"),
                &root.join("snapshot.enc"),
            )
            .unwrap(),
        );
        let cache = Arc::new(
            CacheEngine::open(CacheConfig {
                cache_dir: Some(root.join("cache")),
                shards: 1,
                chunk_size: SIZE,
                l2_region_size_bytes: 128 * 1024,
                l2_max_total_bytes: 1024 * 1024,
                l2_admission: L2AdmissionPolicy::Always,
                ..Default::default()
            })
            .unwrap(),
        );
        let tls = Arc::new(TlsIngressState::new(Arc::new(SniCertRouter::new())).unwrap());
        let pools = Arc::new(UpstreamPoolManager::new());
        let waf = Arc::new(WafProfilePool::new());
        let proxy = Arc::new(
            ProxyPipeline::new(pools.clone(), tls.http01_responder().clone())
                .with_cache(cache.clone())
                .with_waf_pool(waf.clone()),
        );
        let agent = ClusterStateApplier::new(
            tls.clone(),
            pools,
            proxy.clone(),
            waf,
            cache.clone(),
            None,
            cipher.clone(),
            root.join("snapshot.enc"),
        );
        let f = Fixture {
            agent,
            cache,
            proxy,
            cipher,
            port,
        };
        (f, tls)
    }

    async fn verify(&self, n: u8) -> serde_json::Value {
        let expected = snapshot(n, self.port);
        assert_eq!(self.agent.current_revision().await, expected.revision);
        let saved = self
            .cipher
            .load_snapshot(Path::new("snapshot.enc"))
            .unwrap()
            .unwrap();
        assert_eq!(saved, expected);
        assert_eq!(
            self.proxy.sites_snapshot().resolve(HOSTNAME).as_deref(),
            Some(&expected.sites[0])
        );
        assert!(
            self.proxy
                .upstreams()
                .get(&expected.upstreams[0].id)
                .is_some()
        );
        let mut ranges = vec![];
        let mut marks = vec![];
        for i in 1..=n {
            let old = self.cache.lookup_meta(&key(&format!("/old/{i}"))).unwrap();
            let mark = self.cache.check_watermarks(&old);
            assert_eq!(
                mark,
                if i == 2 {
                    InvalidationState::Expired
                } else {
                    InvalidationState::Deleted
                }
            );
            marks.push(format!("{mark:?}"));
            let media = self
                .cache
                .lookup_meta(&key(&format!("/media/{i}")))
                .unwrap();
            assert!(media.has_all_chunks());
            assert_eq!(
                self.cache.check_watermarks(&media),
                InvalidationState::Valid
            );
            ranges.push(range(&self.proxy, i).await);
        }
        json!({"revision":saved.revision.as_u64(),"ttl":saved.sites[0].cache_policy.default_ttl_secs,"marks":marks,"range_sha256":ranges})
    }

    async fn order(&self, stage: &str) -> serde_json::Value {
        let path = "/old/1";
        let reading = matches!(stage, "order-read" | "order-refill" | "order-repeat");
        if !reading {
            self.agent
                .apply_full_snapshot(snapshot(0, self.port))
                .await
                .unwrap();
            store(&self.cache, "/media/1", &payload(1), unix_now_ms());
            let mut first = purge(1);
            first.issued_at_ms = unix_now_ms();
            let mut snap = snapshot(1, self.port);
            snap.purge_watermarks = vec![first.clone()];
            if stage == "order-before" {
                store(&self.cache, path, &payload(2), first.issued_at_ms);
            }
            self.agent.apply_full_snapshot(snap.clone()).await.unwrap();
            if stage != "order-before" {
                store(&self.cache, path, &payload(2), first.issued_at_ms);
            }
            if stage == "order-between" {
                first.id = 2;
                snap.purge_watermarks.push(first);
                self.agent.apply_full_snapshot(snap).await.unwrap();
            }
            self.cache.flush_and_checkpoint().unwrap();
        }
        let saved = self
            .cipher
            .load_snapshot(Path::new("snapshot.enc"))
            .unwrap()
            .unwrap();
        let mark = &saved.purge_watermarks[0];
        let meta = self.cache.lookup_meta(&key(path)).unwrap();
        assert!(meta.has_all_chunks());
        assert_eq!(meta.created_at_ms, mark.issued_at_ms);
        assert!(unix_now_ms() < meta.expires_at_ms);
        let mut result = json!({"state":format!("{:?}",self.cache.check_watermarks(&meta)),
            "seq":meta.created_seq,"purges":saved.purge_watermarks.len()});
        if stage == "order-refill" {
            store(&self.cache, path, &payload(3), mark.issued_at_ms);
            self.cache.flush_and_checkpoint().unwrap();
        }
        if matches!(stage, "order-repeat" | "order-refill") {
            self.agent.restore_from_disk().await.unwrap();
            let meta = self.cache.lookup_meta(&key(path)).unwrap();
            result["replayed"] = json!(format!("{:?}", self.cache.check_watermarks(&meta)));
        }
        if reading {
            assert_eq!(
                self.cache.l1_stats().entries,
                if stage == "order-refill" { 3 } else { 0 }
            );
            let (status, bytes) = request(&self.proxy, path, true).await;
            let source = (2..=4)
                .find(|i| bytes.as_ref() == &payload(*i)[START..=END])
                .unwrap();
            result["response"] =
                json!({"x_cache":status,"payload":source,"sha256":range_digest(&bytes)});
        }
        result
    }

    async fn advance(&self, n: u8, same_ms: bool) {
        let base = snapshot(n - 1, self.port);
        if n == 1 {
            assert_eq!(
                self.agent.apply_full_snapshot(base.clone()).await.unwrap(),
                base.revision
            );
        }
        let goal = snapshot(n, self.port);
        store(
            &self.cache,
            &format!("/media/{n}"),
            &payload(n),
            unix_now_ms(),
        );
        store(
            &self.cache,
            &format!("/old/{n}"),
            &Bytes::from_static(b"obsolete"),
            if same_ms { purge(n).issued_at_ms } else { 1000 },
        );
        let events = [
            EdgeConfigDeltaOp::UpsertSite(Box::new(goal.sites[0].clone())),
            EdgeConfigDeltaOp::Purge(purge(n)),
        ]
        .into_iter()
        .zip(base.revision.as_u64() + 1..)
        .map(|(op, rev)| EdgeRevisionEvent {
            revision: Revision::new(rev),
            timestamp_ms: purge(n).issued_at_ms,
            op,
        })
        .collect();
        assert_eq!(
            self.agent
                .apply_delta_batch(base.revision, goal.revision, events)
                .await
                .unwrap(),
            goal.revision
        );
        self.cache.flush_and_checkpoint().unwrap();
    }
}

#[tokio::test]
async fn replay_keeps_independent_cache_invalidations() {
    let at = unix_now_ms();
    let mut marks = vec![purge(1), purge(2)];
    for mark in &mut marks {
        mark.issued_at_ms = at;
    }
    marks.extend((3..=4098).map(|id| PurgeRequest {
        id,
        site_id: SiteId::new("fixture"),
        kind: PurgeKind::ExactUrl(format!("/other/{id}")),
        mode: PurgeMode::Delete,
        issued_at_ms: at,
    }));
    let end = Revision::new(10 + u64::try_from(marks.len()).unwrap());
    for delta in [false, true] {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let dir = tempfile::tempdir().unwrap();
        let (writer, tls) = Fixture::open(dir.path(), port);
        for path in ["/old/1", "/old/2", "/media/1"] {
            store(&writer.cache, path, &payload(1), at - 1);
        }
        let mut snap = snapshot(0, port);
        if delta {
            let mut cursor = writer.agent.apply_full_snapshot(snap).await.unwrap();
            for batch in marks.chunks(2048) {
                let events = batch
                    .iter()
                    .cloned()
                    .zip(cursor.as_u64() + 1..)
                    .map(|(mark, rev)| EdgeRevisionEvent {
                        revision: Revision::new(rev),
                        timestamp_ms: at,
                        op: EdgeConfigDeltaOp::Purge(mark),
                    })
                    .collect();
                let next = Revision::new(cursor.as_u64() + u64::try_from(batch.len()).unwrap());
                cursor = writer
                    .agent
                    .apply_delta_batch(cursor, next, events)
                    .await
                    .unwrap();
            }
            assert_eq!(cursor, end);
        } else {
            snap.revision = end;
            snap.purge_watermarks.clone_from(&marks);
            assert_eq!(writer.agent.apply_full_snapshot(snap).await.unwrap(), end);
        }
        let states = |f: &Fixture| {
            ["/old/1", "/old/2", "/media/1"].map(|path| {
                let meta = f.cache.lookup_meta(&key(path)).unwrap();
                assert!(meta.has_all_chunks());
                f.cache.check_watermarks(&meta)
            })
        };
        let expected = [
            InvalidationState::Deleted,
            InvalidationState::Expired,
            InvalidationState::Valid,
        ];
        assert_eq!(states(&writer), expected);
        writer.cache.flush_and_checkpoint().unwrap();
        tls.shutdown().await;
        drop(writer);
        drop(tls);
        let (reader, tls) = Fixture::open(dir.path(), port);
        assert_eq!(reader.cache.l1_stats().entries, 0);
        let recovered = reader.cache.l2_recovery_report().unwrap();
        assert_eq!(
            (recovered.restored_metas, recovered.restored_chunks),
            (3, 9)
        );
        assert_eq!(reader.agent.restore_from_disk().await.unwrap(), Some(end));
        let restored = states(&reader);
        let saved = reader
            .cipher
            .load_snapshot(&dir.path().join("snapshot.enc"))
            .unwrap()
            .unwrap();
        assert_eq!(reader.agent.restore_from_disk().await.unwrap(), Some(end));
        let repeated = states(&reader);
        let (hits, mut paths) = tokio::sync::mpsc::unbounded_channel();
        let origin = async {
            loop {
                let (stream, _) = listener.accept().await.unwrap();
                let service = hyper::service::service_fn(|req: Request<hyper::body::Incoming>| {
                    let path = req.uri().path();
                    hits.send(path.to_owned()).unwrap();
                    let body = match path {
                        "/old/1" => payload(2),
                        "/old/2" => payload(3),
                        _ => panic!("unexpected origin request"),
                    };
                    async move {
                        Ok::<_, std::convert::Infallible>(
                            http::Response::builder()
                                .header(CONTENT_LENGTH, LEN.to_string())
                                .header(http::header::CACHE_CONTROL, "public, max-age=600")
                                .body(http_body_util::Full::new(body))
                                .unwrap(),
                        )
                    }
                });
                hyper::server::conn::http1::Builder::new()
                    .keep_alive(false)
                    .serve_connection(hyper_util::rt::TokioIo::new(stream), service)
                    .await
                    .unwrap();
            }
        };
        let verify = async {
            for (path, partial, version, cache_status) in [
                ("/old/1", true, 2, "MISS"),
                ("/old/2", false, 3, "EXPIRED"),
                ("/media/1", true, 1, "HIT"),
                ("/old/1", false, 2, "HIT"),
                ("/old/2", true, 3, "HIT"),
            ] {
                let (observed_cache, data) = request(&reader.proxy, path, partial).await;
                let body = payload(version);
                let expected_body = if partial {
                    &body[START..=END]
                } else {
                    &body[..]
                };
                assert_eq!(
                    (observed_cache.as_str(), range_digest(&data)),
                    (cache_status, range_digest(expected_body)),
                    "{path} delta={delta}"
                );
                assert_eq!(data.as_ref(), expected_body);
                if cache_status != "HIT" {
                    assert_eq!(paths.try_recv().unwrap(), path);
                }
                assert!(paths.is_empty());
            }
        };
        tokio::select! {
            () = origin => panic!("origin stopped"),
            result = tokio::time::timeout(std::time::Duration::from_secs(5), verify) => result.unwrap(),
        }
        assert_eq!(restored, expected, "offline replay, delta={delta}");
        assert_eq!(repeated, expected);
        assert_eq!(saved.purge_watermarks, marks);
        tls.shutdown().await;
    }
}

#[tokio::test]
async fn replay_rejects_oversize_before_publishing_revision() {
    let dir = tempfile::tempdir().unwrap();
    let (writer, tls) = Fixture::open(dir.path(), 8080);
    let mut initial = snapshot(2, 8080);
    let rev = writer
        .agent
        .apply_full_snapshot(initial.clone())
        .await
        .unwrap();
    let path = dir.path().join("snapshot.enc");
    let before = fs::read(&path).unwrap();
    store(&writer.cache, "/old/3", &payload(1), 1000);
    let meta = writer.cache.lookup_meta(&key("/old/3")).unwrap();
    let next = Revision::new(rev.as_u64() + 1);
    let mark = purge(3);
    let mut large = initial.sites[0].clone();
    large
        .hosts
        .push("x".repeat(nozdormu_proto::DEFAULT_MAX_FRAME_BYTES));
    let change = |site| {
        vec![
            EdgeRevisionEvent {
                revision: next,
                timestamp_ms: mark.issued_at_ms,
                op: EdgeConfigDeltaOp::Purge(mark.clone()),
            },
            EdgeRevisionEvent {
                revision: Revision::new(next.as_u64() + 1),
                timestamp_ms: mark.issued_at_ms,
                op: EdgeConfigDeltaOp::UpsertSite(Box::new(site)),
            },
        ]
    };
    let end = Revision::new(next.as_u64() + 1);
    let result = writer
        .agent
        .apply_delta_batch(rev, end, change(large))
        .await;
    assert!(matches!(
        result,
        Err(nozdormu_edge_agent::AgentError::Config(_))
    ));
    assert_eq!(writer.agent.current_revision().await, rev);
    assert_eq!(fs::read(&path).unwrap(), before);
    assert_eq!(
        writer.cipher.load_snapshot(&path).unwrap().as_ref(),
        Some(&initial)
    );
    assert_eq!(
        writer.cache.check_watermarks(&meta),
        InvalidationState::Valid
    );
    initial.sites[0].cache_policy.default_ttl_secs += 1;
    let retry = change(initial.sites[0].clone());
    assert_eq!(
        writer
            .agent
            .apply_delta_batch(rev, end, retry)
            .await
            .unwrap(),
        end
    );
    initial.purge_watermarks.push(mark);
    initial.revision = end;
    assert_eq!(writer.cipher.load_snapshot(&path).unwrap(), Some(initial));
    assert_eq!(
        writer.cache.check_watermarks(&meta),
        InvalidationState::Deleted
    );
    tls.shutdown().await;
}

#[tokio::test]
#[ignore = "requires the isolated G4.2 process driver"]
async fn state_compat() {
    let stage = std::env::var("EDGE_FIXTURE_STAGE").unwrap();
    let port = std::env::var("EDGE_FIXTURE_PORT")
        .unwrap()
        .parse::<u16>()
        .unwrap();
    let (before, after) = match stage.as_str() {
        "order-before" | "order-after" | "order-between" | "seed" | "tie-seed" => (0, 1),
        "order-read" | "order-refill" | "order-repeat" | "tie-read" => (1, 1),
        "upgrade" => (1, 2),
        "return" => (2, 3),
        "inspect" | "cold" => (3, 3),
        _ => panic!("bad fixture stage"),
    };
    assert_eq!(
        fs::read_to_string("fixture.marker").unwrap(),
        "edge-g4-disposable"
    );
    let path = Path::new("snapshot.enc");
    let key_path = Path::new("snapshot.key");
    assert_eq!(key_path.is_file(), before != 0);
    assert_eq!(path.is_file(), before != 0);
    let (f, tls) = Fixture::open(Path::new("."), port);
    let report = f.cache.l2_recovery_report().unwrap();
    let cold = stage == "cold";
    let objects = if cold { 0 } else { usize::from(before) };
    assert_eq!((report.healthy_shards, report.degraded_shards), (1, 0));
    assert_eq!(
        (report.restored_metas, report.restored_chunks),
        (
            2 * objects,
            if stage.starts_with("order-") {
                6 * objects
            } else {
                4 * objects
            }
        )
    );
    assert_eq!(f.cache.l1_stats().entries, 0);
    let rev = f.agent.restore_from_disk().await.unwrap();
    assert_eq!(rev, (before != 0).then(|| snapshot(before, port).revision));
    let mut result = json!({"stage":stage, "metas":report.restored_metas, "chunks":report.restored_chunks, "restored_revision":rev.map(Revision::as_u64)});
    if stage.starts_with("order-") {
        result["order"] = Box::pin(f.order(&stage)).await;
    } else if cold {
        assert!(f.cache.lookup_meta(&key("/media/1")).is_none());
        let addr = ([127, 0, 0, 1], 40001).into();
        let ctx = ConnContext {
            client_addr: addr,
            local_addr: addr,
            is_tls: false,
            tls_sni: None,
            protocol: IngressProtocol::Http1,
        };
        let req = Request::builder()
            .uri("/media/1")
            .header(HOST, HOSTNAME)
            .body(empty_body())
            .unwrap();
        let response = f.proxy.handle(req, &ctx).await;
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(response.headers()[X_CACHE_HEADER], "MISS");
        assert_eq!(
            response.into_body().collect().await.unwrap().to_bytes(),
            payload(1)
        );
        result["refill"] = json!(range(&f.proxy, 1).await);
    } else if stage == "tie-read" {
        let old = f.cache.lookup_meta(&key("/old/1")).unwrap();
        assert_eq!(old.created_at_ms, purge(1).issued_at_ms);
        result["same_ms"] = json!(format!("{:?}", f.cache.check_watermarks(&old)));
        result["created_seq"] = json!(old.created_seq);
    } else {
        if before != 0 {
            result["read"] = Box::pin(f.verify(before)).await;
            assert_eq!(f.cache.l1_stats().entries, 3 * objects);
        }
        if after != before {
            f.advance(after, stage == "tie-seed").await;
            result["write"] = Box::pin(f.verify(after)).await;
        }
    }
    result["l1_after"] = json!(f.cache.l1_stats().entries);
    tls.shutdown().await;
    fs::write("../observed.json", serde_json::to_vec(&result).unwrap()).unwrap();
}
