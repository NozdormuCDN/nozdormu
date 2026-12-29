//! Offline WatchHub session fanout. Exercise the same crate-private Hello and queue paths as
//! server.rs without exporting a test API or opening sockets. The replica is a test oracle,
//! not either agent: timings end at in-memory observation, not persistence or a business reply.
#![allow(clippy::unwrap_used, clippy::print_stderr)]

use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};

use nozdormu_ctrl_hub::{WatchHubConfig, config, error};
use nozdormu_ctrl_pki::{ClusterCa, ClusterCaConfig};
use nozdormu_ctrl_store::{CtrlStore, EnvelopeCipher, RedbCtrlStore, sha256_hex};
use nozdormu_proto::{
    CachePolicyConfig, CertificateReceiptV1, CompressionConfig, CtrlToDnsFrame, CtrlToEdgeFrame,
    DnsConfigDeltaOp, DnsToCtrlFrame, DnsZoneConfig, DnsZoneId, EdgeConfigDeltaOp, EdgeToCtrlFrame,
    IpAclConfig, NodeId, Revision, SiteConfig, SiteId, SiteWafBinding, TenantConfig, TenantId,
    UpstreamPoolId,
};
use serde::{Deserialize, Serialize};
use tempfile::TempDir;
use tokio::sync::mpsc;

#[allow(dead_code, unreachable_pub)]
#[path = "../src/hub.rs"]
mod hub;
use hub::WatchHub;

const CAPACITY: usize = 2;

#[derive(Clone, Copy, Debug)]
enum Domain {
    Edge,
    Dns,
}

async fn fixture() -> (TempDir, WatchHub) {
    let dir = TempDir::new().unwrap();
    let store: Arc<dyn CtrlStore> = Arc::new(
        RedbCtrlStore::open(dir.path().join("fanout.redb"))
            .await
            .unwrap(),
    );
    let cipher = Arc::new(EnvelopeCipher::new(1, [0x33; 32]).unwrap());
    let ca = ClusterCa::load_or_init(store.clone(), cipher.clone(), ClusterCaConfig::default())
        .await
        .unwrap();
    let config = WatchHubConfig {
        outbound_channel_capacity: CAPACITY,
        ..Default::default()
    };
    (dir, WatchHub::new(store, cipher, Arc::new(ca), config))
}

impl Domain {
    async fn commit(self, hub: &WatchHub, version: u32) -> Revision {
        let tenant_id = TenantId::new("fixture");
        match self {
            Self::Edge => hub
                .store()
                .upsert_site(SiteConfig {
                    automatic_https: std::collections::BTreeMap::new(),
                    id: SiteId::new("site"),
                    tenant_id,
                    hosts: vec![format!("v{version}.example.test")],
                    upstream_pool: UpstreamPoolId::new("pool"),
                    origin_shield: None,
                    cache_policy: CachePolicyConfig::default(),
                    rules: vec![],
                    acl: IpAclConfig::default(),
                    rate_limit: None,
                    url_auth: None,
                    compression: CompressionConfig::default(),
                    waf: SiteWafBinding::default(),
                    h3_alt_svc: false,
                })
                .await
                .unwrap(),
            Self::Dns => hub
                .store()
                .upsert_dns_zone(DnsZoneConfig {
                    id: DnsZoneId::new("zone"),
                    tenant_id,
                    origin: "example.test".into(),
                    primary_ns: "ns.example.test".into(),
                    admin_mbox: "admin.example.test".into(),
                    soa_serial: version,
                    refresh_secs: 3600,
                    retry_secs: 600,
                    expire_secs: 86400,
                    minimum_ttl_secs: 60,
                    ns_records: vec!["ns.example.test".into()],
                    dnssec_enabled: false,
                    enabled: true,
                })
                .await
                .unwrap(),
        }
    }

    async fn push(self, hub: &WatchHub) {
        match self {
            Self::Edge => hub.push_pending_revisions().await.unwrap(),
            Self::Dns => hub.push_pending_dns_revisions().await.unwrap(),
        }
    }

    async fn authority(self, hub: &WatchHub) -> State {
        match self {
            Self::Edge => {
                let snap = hub.store().build_edge_snapshot(hub.cipher()).await.unwrap();
                State::single(snap.revision, &snap.sites)
            }
            Self::Dns => {
                let snap = hub.store().build_dns_snapshot(hub.cipher()).await.unwrap();
                State::single(snap.revision, &snap.zones)
            }
        }
    }

    async fn compact(self, hub: &WatchHub, keep: Revision) {
        let removed = match self {
            Self::Edge => hub.store().compact_changelog_before(keep).await.unwrap(),
            Self::Dns => hub
                .store()
                .compact_dns_changelog_before(keep)
                .await
                .unwrap(),
        };
        assert!(removed > 0);
    }

    async fn connect(
        self,
        hub: &WatchHub,
        n: usize,
        last_seen_rev: Revision,
    ) -> Result<Session, error::HubError> {
        let node_id = NodeId::new(format!("{self:?}-{n}"));
        let id = hub.allocate_session_id();
        let stream = match self {
            Self::Edge => {
                let (tx, rx) = mpsc::channel(hub.config().outbound_channel_capacity);
                hub.handle_authenticated_frame(
                    &node_id,
                    id,
                    &tx,
                    EdgeToCtrlFrame::Hello {
                        node_id: node_id.clone(),
                        last_seen_rev,
                        capabilities: vec![],
                    },
                )
                .await?;
                Stream::Edge(rx)
            }
            Self::Dns => {
                let (tx, rx) = mpsc::channel(hub.config().outbound_channel_capacity);
                hub.handle_authenticated_dns_frame(
                    &node_id,
                    id,
                    &tx,
                    DnsToCtrlFrame::Hello {
                        node_id: node_id.clone(),
                        last_seen_rev,
                        capabilities: vec![],
                    },
                )
                .await?;
                Stream::Dns(rx)
            }
        };
        Ok(Session {
            node_id,
            id,
            stream,
        })
    }
}

enum Stream {
    Edge(mpsc::Receiver<CtrlToEdgeFrame>),
    Dns(mpsc::Receiver<CtrlToDnsFrame>),
}

struct Session {
    node_id: NodeId,
    id: u64,
    stream: Stream,
}

impl Session {
    async fn disconnect(self, hub: &WatchHub) {
        match self.stream {
            Stream::Edge(_) => hub.unregister_session(&self.node_id, self.id).await,
            Stream::Dns(_) => hub.unregister_dns_session(&self.node_id, self.id).await,
        }
    }

    fn edge_frame(&mut self) -> CtrlToEdgeFrame {
        let Stream::Edge(rx) = &mut self.stream else {
            unreachable!()
        };
        rx.try_recv().unwrap()
    }

    async fn acknowledge(&self, hub: &WatchHub, receipt: CertificateReceiptV1) {
        let (tx, _) = mpsc::channel(1);
        hub.handle_authenticated_frame(
            &self.node_id,
            self.id,
            &tx,
            EdgeToCtrlFrame::CertificateReceiptV1(receipt),
        )
        .await
        .unwrap();
    }

    fn backlog(&self) -> usize {
        match &self.stream {
            Stream::Edge(rx) => rx.len(),
            Stream::Dns(rx) => rx.len(),
        }
    }

    fn receive(&mut self) -> Update {
        match &mut self.stream {
            Stream::Edge(rx) => match rx.try_recv().unwrap() {
                CtrlToEdgeFrame::FullSnapshot(s) => {
                    Update::Full(State::single(s.revision, &s.sites))
                }
                CtrlToEdgeFrame::DeltaBatch {
                    from_rev,
                    to_rev,
                    events,
                } => Update::Batch(
                    from_rev,
                    to_rev,
                    events
                        .into_iter()
                        .map(|ev| {
                            let EdgeConfigDeltaOp::UpsertSite(site) = ev.op else {
                                panic!("unexpected site event")
                            };
                            State::new(ev.revision, &site)
                        })
                        .collect(),
                ),
                _ => panic!("expected Edge configuration"),
            },
            Stream::Dns(rx) => match rx.try_recv().unwrap() {
                CtrlToDnsFrame::FullSnapshot(s) => {
                    Update::Full(State::single(s.revision, &s.zones))
                }
                CtrlToDnsFrame::DeltaBatch {
                    from_rev,
                    to_rev,
                    events,
                } => Update::Batch(
                    from_rev,
                    to_rev,
                    events
                        .into_iter()
                        .map(|ev| {
                            let DnsConfigDeltaOp::UpsertZone(zone) = ev.op else {
                                panic!("unexpected zone event")
                            };
                            State::new(ev.revision, &zone)
                        })
                        .collect(),
                ),
                _ => panic!("expected DNS configuration"),
            },
        }
    }
}

// The fixture changes exactly one object per domain. Hash the whole projected object,
// excluding wall-clock event timestamps and the separate DNS health stream.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
struct State {
    rev: Revision,
    object: Vec<u8>,
}

enum Update {
    Full(State),
    Batch(Revision, Revision, Vec<State>),
}

impl State {
    fn new(rev: Revision, item: &impl Serialize) -> Self {
        let object = serde_json::to_vec(item).unwrap();
        assert!(object.len() <= 4096, "fixture object budget exceeded");
        Self { rev, object }
    }

    fn single(rev: Revision, items: &[impl Serialize]) -> Self {
        assert_eq!(items.len(), 1);
        Self::new(rev, &items[0])
    }

    fn apply(&mut self, update: Update) -> Result<(), &'static str> {
        match update {
            Update::Full(next) if next.rev >= self.rev => *self = next,
            Update::Full(_) => return Err("stale snapshot"),
            Update::Batch(from, to, events) => {
                if from != self.rev {
                    return Err("wrong base");
                }
                let mut cursor = from;
                for event in &events {
                    if cursor.checked_next() != Some(event.rev) {
                        return Err("noncontiguous");
                    }
                    cursor = event.rev;
                }
                if cursor != to {
                    return Err("wrong end");
                }
                if let Some(last) = events.into_iter().last() {
                    *self = last;
                }
            }
        }
        Ok(())
    }
}

#[tokio::test]
async fn hello_ahead_of_authority_cannot_roll_back_a_replica() {
    let (_dir, hub) = fixture().await;
    for domain in [Domain::Edge, Domain::Dns] {
        let current = domain.commit(&hub, 1).await;
        assert!(
            matches!(
                domain.connect(&hub, 0, current.next()).await,
                Err(error::HubError::RevisionAhead { .. })
            ),
            "{domain:?} sent an older snapshot"
        );
        let node = NodeId::new(format!("{domain:?}-0"));
        assert!(hub.store().get_node(&node).await.unwrap().is_none());
    }
}

#[tokio::test]
async fn full_queue_does_not_lose_revisions_or_block_other_sessions() {
    for domain in [Domain::Edge, Domain::Dns] {
        let (_dir, hub) = fixture().await;
        domain.commit(&hub, 1).await;
        let mut slow = domain.connect(&hub, 0, Revision::ZERO).await.unwrap();
        let mut fast = domain.connect(&hub, 1, Revision::ZERO).await.unwrap();
        let mut broadcasts = hub.subscribe_dns_frames();
        let mut online = State::default();
        online.apply(fast.receive()).unwrap();
        for version in 2..=4 {
            domain.commit(&hub, version).await;
            tokio::time::timeout(Duration::from_secs(1), domain.push(&hub))
                .await
                .unwrap();
            let base = online.rev;
            online.apply(fast.receive()).unwrap();
            assert_eq!(online, domain.authority(&hub).await);
            if matches!(domain, Domain::Dns) {
                assert!(
                    matches!(broadcasts.try_recv(), Ok(CtrlToDnsFrame::DeltaBatch { from_rev, to_rev, .. }) if from_rev == base && to_rev == online.rev)
                );
            }
        }
        assert_eq!(slow.backlog(), CAPACITY);
        let mut delayed = State::default();
        delayed.apply(slow.receive()).unwrap();
        delayed.apply(slow.receive()).unwrap();
        domain.push(&hub).await;
        delayed.apply(slow.receive()).unwrap();
        assert_eq!(delayed, online);
        assert_eq!(fast.backlog(), 0);
        assert!(
            broadcasts.is_empty(),
            "catch-up must not replay a public broadcast"
        );
    }
}

// Separate the simulated replica's persisted cursor from its in-memory candidate. A child
// of a regular file reliably fails to open, including when running the test as root.
fn save(path: &Path, state: &State) -> std::io::Result<()> {
    let mut file = tempfile::NamedTempFile::new_in(path.parent().unwrap())?;
    serde_json::to_writer(&mut file, state)?;
    file.as_file().sync_all()?;
    file.persist(path)?;
    Ok(())
}

async fn recovery(
    domain: Domain,
    hub: &WatchHub,
    dir: &Path,
    sessions: &mut [Session],
    states: &mut [State],
) {
    let previous = states[0].clone();
    let file = dir.join("replica.json");
    save(&file, &previous).unwrap();
    // Reconnect at the tip: an empty equal-endpoint batch is valid in both domains.
    let mut same = domain.connect(hub, 0, previous.rev).await.unwrap();
    let empty = same.receive();
    assert!(matches!(&empty, Update::Batch(a,b,v) if *a == previous.rev && a == b && v.is_empty()));
    states[0].apply(empty).unwrap();
    same.disconnect(hub).await;

    domain.commit(hub, 7).await;
    let mut midway = domain.connect(hub, 1, previous.rev).await.unwrap();
    states[1].apply(midway.receive()).unwrap();
    // DNS reconnects also receive a separate health snapshot, outside the revision domain.
    if let Stream::Dns(rx) = &mut midway.stream {
        assert!(matches!(
            rx.try_recv(),
            Ok(CtrlToDnsFrame::HealthSnapshot(_))
        ));
    }
    sessions[1] = midway;
    let end = domain.commit(hub, 8).await;
    domain.push(hub).await;
    let Update::Batch(from, to, events) = sessions[2].receive() else {
        panic!("expected two deltas")
    };
    assert_eq!((from, to, events.len()), (previous.rev, end, 2));
    for malformed in [
        Update::Batch(from, to, vec![]),
        Update::Batch(from, to, vec![events[1].clone()]),
        Update::Batch(from, to, vec![events[1].clone(), events[0].clone()]),
        Update::Batch(from, to, vec![events[0].clone(), events[0].clone()]),
        Update::Batch(from, from, events.clone()),
    ] {
        assert!(states[2].apply(malformed).is_err());
        assert_eq!(states[2], previous);
    }
    states[2]
        .apply(Update::Batch(from, to, events.clone()))
        .unwrap();
    assert!(states[2].apply(Update::Batch(from, to, events)).is_err());
    assert!(states[2].apply(Update::Full(previous.clone())).is_err());
    let authority = domain.authority(hub).await;
    for i in 1..sessions.len() {
        if i != 2 {
            states[i].apply(sessions[i].receive()).unwrap();
        }
        assert_eq!(states[i], authority);
    }
    assert!(save(&file.join("blocked"), &states[2]).is_err());
    let recovered: State = serde_json::from_slice(&std::fs::read(&file).unwrap()).unwrap();
    assert_eq!(recovered, previous);
    domain.compact(hub, end).await;
    sessions[0] = domain.connect(hub, 0, recovered.rev).await.unwrap();
    let full = sessions[0].receive();
    assert!(matches!(&full, Update::Full(_)));
    states[0].apply(full).unwrap();
    assert_eq!(states[0], authority);
    save(&file, &states[0]).unwrap();
    assert_eq!(
        serde_json::from_slice::<State>(&std::fs::read(file).unwrap()).unwrap(),
        authority
    );
}

async fn run_tier(domain: Domain, size: usize) {
    // Fixed queue, object, batch and session bounds. Refuse larger payload budgets rather
    // than treating a partial tier as a successful simulation.
    assert!(size <= 1000 && size * (1 + CAPACITY * 2) * 4096 <= 24 * 1024 * 1024);
    let (dir, hub) = fixture().await;
    domain.commit(&hub, 1).await;
    let base = domain.authority(&hub).await;
    let mut sessions = Vec::with_capacity(size);
    let mut states = vec![State::default(); size];
    for (i, state) in states.iter_mut().enumerate() {
        let mut session = domain.connect(&hub, i, Revision::ZERO).await.unwrap();
        state.apply(session.receive()).unwrap();
        assert_eq!(*state, base);
        sessions.push(session);
    }
    let mut latencies = Vec::with_capacity(5 * size);
    let mut commits = Vec::new();
    let mut expected = Vec::new();
    let mut peak = 0;
    for version in 2..=6 {
        let rev = domain.commit(&hub, version).await;
        commits.push(Instant::now());
        domain.push(&hub).await;
        let authority = domain.authority(&hub).await;
        assert_eq!(authority.rev, rev);
        expected.push(authority);
        for (i, (session, state)) in sessions.iter_mut().zip(&mut states).enumerate() {
            peak = peak.max(session.backlog());
            if i % 10 == 0 && version == 2 {
                continue;
            }
            while session.backlog() > 0 {
                state.apply(session.receive()).unwrap();
                let index = usize::try_from(state.rev.as_u64() - base.rev.as_u64() - 1).unwrap();
                assert_eq!(*state, expected[index]);
                latencies.push(commits[index].elapsed().as_micros());
            }
            assert_eq!(state.rev, rev);
        }
    }
    assert_eq!(peak, CAPACITY);
    assert_eq!(latencies.len(), 5 * size);
    latencies.sort_unstable();
    let percentile = |p: usize| latencies[(p * latencies.len()).div_ceil(100) - 1];
    recovery(domain, &hub, dir.path(), &mut sessions, &mut states).await;
    // Restore old content by committing a new revision, never by rewinding the cursor.
    let rollback = domain.commit(&hub, 1).await;
    domain.push(&hub).await;
    let authority = domain.authority(&hub).await;
    assert_eq!(authority.object, base.object);
    assert_eq!(authority.rev, rollback);
    for (session, state) in sessions.iter_mut().zip(&mut states) {
        state.apply(session.receive()).unwrap();
        assert_eq!(*state, authority);
        assert_eq!(session.backlog(), 0);
    }
    eprintln!(
        "redb domain={domain:?} sessions={size} samples={} commit_to_observation_us p50={} p95={} p99={} peak_queue={peak} final_queue=0 full_resync=1 revision={rollback} sha256={}",
        latencies.len(),
        percentile(50),
        percentile(95),
        percentile(99),
        sha256_hex(&serde_json::to_vec(&authority).unwrap())
    );
}

#[tokio::test]
async fn revision_fanout_redb() {
    for size in [10, 100, 1000] {
        for domain in [Domain::Edge, Domain::Dns] {
            tokio::time::timeout(Duration::from_secs(90), run_tier(domain, size))
                .await
                .unwrap();
        }
        eprintln!("redb max_completed_sessions_per_domain={size}");
    }
}

async fn published_site(hub: &WatchHub) -> (TenantConfig, CertificateReceiptV1) {
    use nozdormu_ctrl_store::{CertificateLifecycle, SecretAad};
    use nozdormu_proto::CertificatePolicy;
    use zilliax::{Algorithm, Challenge, Identity, Plan, Slot, Source, hosted::Intent};
    let store = hub.store();
    let now = time::OffsetDateTime::now_utc();
    let clock = now.unix_timestamp();
    let tenant = TenantConfig {
        id: "test".into(),
        name: "test".into(),
        enabled: true,
        created_at_ms: 0,
        certificates: Some(CertificatePolicy {
            domains: ["example.org".into()].into(),
            targets: None,
        }),
    };
    store.upsert_tenant(tenant.clone()).await.unwrap();
    let plan = Plan::new(
        Slot::new("test", "private", "app").unwrap(),
        Identity::server(["app.example.org"]).unwrap(),
        Source::Private,
        ["Edge-1"],
    )
    .unwrap();
    let mut record =
        CertificateLifecycle::new(Intent::new(plan, Challenge::Auto, Algorithm::P256).unwrap());
    let id = record.id();
    let ca = nozdormu_test_pki::issuer();
    let epoch = record.state.claim("leader", clock, 20).unwrap();
    let key = Algorithm::P256.private_key_pem().unwrap();
    record
        .state
        .prepare(
            epoch,
            hub.cipher()
                .seal(SecretAad::certificate_key("test", "app"), key.as_bytes())
                .unwrap(),
            clock,
        )
        .unwrap();
    record.state.issue_private(epoch, &ca, key, now).unwrap();
    let saved = store.commit_certificate_lifecycle(record).await.unwrap();
    let expected = &saved.state.staged.as_ref().unwrap().version;
    let receipt = CertificateReceiptV1 {
        id,
        revision: saved.revision,
        operation: expected.operation.clone(),
        deployment: saved.state.deployment,
        fingerprint: expected.info.fingerprint.clone(),
        listener: "127.0.0.1:443".parse().unwrap(),
        protocol: "h2".into(),
    };
    (tenant, receipt)
}

#[tokio::test]
async fn recipient_scope_and_live_certificate_receipts_survive_resync() {
    let (_dir, hub) = fixture().await;
    let store = hub.store();
    let (mut tenant, receipt) = published_site(&hub).await;
    let id = receipt.id.clone();
    let read = async || store.get_certificate_lifecycle(&id).await.unwrap().unwrap();
    let mut first = Domain::Edge.connect(&hub, 1, Revision::ZERO).await.unwrap();
    let mut second = Domain::Edge.connect(&hub, 2, Revision::ZERO).await.unwrap();
    for (session, count) in [(&mut first, 1), (&mut second, 0)] {
        let CtrlToEdgeFrame::FullSnapshot(snap) = session.edge_frame() else {
            unreachable!()
        };
        assert_eq!(snap.certificates.len(), count);
    }
    second.acknowledge(&hub, receipt.clone()).await;
    first
        .acknowledge(
            &hub,
            CertificateReceiptV1 {
                fingerprint: "wrong".into(),
                ..receipt.clone()
            },
        )
        .await;
    assert!(read().await.state.active.is_none());
    first.acknowledge(&hub, receipt.clone()).await;
    let mut saved = read().await;
    assert!(saved.state.active.is_some());
    let mut next = saved.state.intent.clone();
    next.plan.targets = ["Edge-2".into()].into();
    saved.state.reconcile(next).unwrap();
    let changed = store.commit_certificate_lifecycle(saved).await.unwrap();
    hub.push_pending_revisions().await.unwrap();
    for (session, allow) in [(&mut first, false), (&mut second, true)] {
        let CtrlToEdgeFrame::DeltaBatch { events, to_rev, .. } = session.edge_frame() else {
            unreachable!()
        };
        assert_eq!(to_rev, changed.revision);
        assert_eq!(events.len(), 1);
        if allow {
            assert!(matches!(events[0].op, EdgeConfigDeltaOp::UpsertCert(_)));
        } else {
            assert_eq!(events[0].op, EdgeConfigDeltaOp::DeleteCert(id.clone()));
        }
    }
    first.acknowledge(&hub, receipt.clone()).await;
    assert!(read().await.state.observations.is_empty());
    tenant.enabled = false;
    store.upsert_tenant(tenant).await.unwrap();
    hub.push_pending_revisions().await.unwrap();
    let CtrlToEdgeFrame::DeltaBatch { events, .. } = second.edge_frame() else {
        panic!("missing grant withdrawal")
    };
    assert_eq!(events[0].op, EdgeConfigDeltaOp::DeleteCert(id.clone()));
    second.disconnect(&hub).await;
    let mut resumed = Domain::Edge
        .connect(&hub, 2, receipt.revision)
        .await
        .unwrap();
    let CtrlToEdgeFrame::DeltaBatch { events, .. } = resumed.edge_frame() else {
        unreachable!()
    };
    assert_eq!(events[0].op, EdgeConfigDeltaOp::DeleteCert(id));
}

#[tokio::test]
async fn receipt_replay_after_reconnect_cannot_advance_the_deployment() {
    let (_dir, hub) = fixture().await;
    let (_, receipt) = published_site(&hub).await;
    let read = async || {
        hub.store()
            .get_certificate_lifecycle(&receipt.id)
            .await
            .unwrap()
            .unwrap()
    };
    let mut first = Domain::Edge.connect(&hub, 1, Revision::ZERO).await.unwrap();
    assert!(matches!(
        first.edge_frame(),
        CtrlToEdgeFrame::FullSnapshot(_)
    ));
    first.acknowledge(&hub, receipt.clone()).await;
    let accepted = read().await;
    assert_eq!(accepted.activity.deliveries, 1);
    first.disconnect(&hub).await;
    let mut resumed = Domain::Edge.connect(&hub, 1, Revision::ZERO).await.unwrap();
    assert!(matches!(
        resumed.edge_frame(),
        CtrlToEdgeFrame::FullSnapshot(_)
    ));
    resumed.acknowledge(&hub, receipt.clone()).await;
    let replayed = read().await;
    assert_eq!(replayed.version, accepted.version);
    assert_eq!(replayed.activity, accepted.activity);
}

#[tokio::test]
async fn mesh_membership_catches_up_after_an_initial_snapshot_fills_the_queue() {
    use nozdormu_proto::{CAP_MESH_ROUTE_V1, MeshExecutionMode};
    let (_dir, hub) = fixture().await;
    let (tx, mut rx) = mpsc::channel(1);
    tokio::time::timeout(
        Duration::from_secs(2),
        hub.register_session(
            NodeId::new("edge"),
            1,
            tx,
            Revision::ZERO,
            vec![CAP_MESH_ROUTE_V1.into()],
        ),
    )
    .await
    .unwrap()
    .unwrap();
    hub.set_mesh_execution_mode(MeshExecutionMode::Observe)
        .await;
    hub.set_mesh_execution_mode(MeshExecutionMode::Simulate)
        .await;
    assert!(matches!(
        rx.recv().await,
        Some(CtrlToEdgeFrame::FullSnapshot(_) | CtrlToEdgeFrame::FullSnapshotV2(_))
    ));
    hub.push_pending_revisions().await.unwrap();
    let CtrlToEdgeFrame::MeshRosterV1(applied) = rx.try_recv().unwrap() else {
        unreachable!()
    };
    assert_eq!(applied, hub.current_mesh_roster().await);
    hub.push_pending_revisions().await.unwrap();
    assert!(rx.try_recv().is_err());
}

#[tokio::test]
async fn origin_keys_only_reach_current_tenant_targets() {
    use nozdormu_ctrl_store::SecretAad;
    use nozdormu_ctrl_store::{EncryptedOriginMtls, UpstreamPoolConfig};
    use nozdormu_proto::{CertificatePolicy, HealthCheckConfig, LbPolicy, UpstreamEndpoint};
    let (_dir, hub) = fixture().await;
    let store = hub.store();
    let mut tenant = TenantConfig {
        id: "tenant".into(),
        name: "tenant".into(),
        enabled: true,
        created_at_ms: 0,
        certificates: Some(CertificatePolicy {
            domains: std::collections::BTreeSet::new(),
            targets: Some(["Edge-1".into()].into()),
        }),
    };
    store.upsert_tenant(tenant.clone()).await.unwrap();
    let mut pool = UpstreamPoolConfig {
        id: "pool".into(),
        tenant_id: tenant.id.clone(),
        endpoints: vec![UpstreamEndpoint {
            addr: "origin.internal:443".into(),
            weight: 1,
            tls: true,
        }],
        lb_policy: LbPolicy::P2cEwma,
        health_check: HealthCheckConfig::default(),
        origin_sni: None,
        origin_mtls: Some(EncryptedOriginMtls::External {
            client_cert_pem: "first".into(),
            encrypted_client_key: hub
                .cipher()
                .seal(
                    SecretAad::upstream_origin_mtls("tenant", "pool"),
                    b"test-key",
                )
                .unwrap(),
            ca_pem: None,
        }),
        pqc_strict: false,
    };
    let rev = store.upsert_upstream_pool(pool.clone()).await.unwrap();
    let mut first = Domain::Edge.connect(&hub, 1, Revision::ZERO).await.unwrap();
    let mut second = Domain::Edge.connect(&hub, 2, Revision::ZERO).await.unwrap();
    for (session, count) in [(&mut first, 1), (&mut second, 0)] {
        let CtrlToEdgeFrame::FullSnapshot(snap) = session.edge_frame() else {
            unreachable!()
        };
        assert_eq!(snap.upstreams.len(), count);
    }
    let Some(EncryptedOriginMtls::External {
        client_cert_pem, ..
    }) = &mut pool.origin_mtls
    else {
        unreachable!()
    };
    *client_cert_pem = "second".into();
    store.upsert_upstream_pool(pool.clone()).await.unwrap();
    tenant.certificates.as_mut().unwrap().targets = Some(["Edge-2".into()].into());
    store.upsert_tenant(tenant).await.unwrap();
    hub.push_pending_revisions().await.unwrap();
    for (session, allowed) in [(&mut first, false), (&mut second, true)] {
        let CtrlToEdgeFrame::DeltaBatch { events, .. } = session.edge_frame() else {
            unreachable!()
        };
        assert_eq!(events.len(), 2);
        for event in events {
            assert_eq!(
                matches!(event.op, EdgeConfigDeltaOp::UpsertUpstream(_)),
                allowed
            );
        }
    }
    second.disconnect(&hub).await;
    store
        .exchange_upstream_pool(Some(pool.clone()), None)
        .await
        .unwrap();
    let mut resumed = Domain::Edge.connect(&hub, 2, rev).await.unwrap();
    let CtrlToEdgeFrame::DeltaBatch { events, .. } = resumed.edge_frame() else {
        unreachable!()
    };
    assert!(
        events
            .iter()
            .all(|e| e.op == EdgeConfigDeltaOp::DeleteUpstream(pool.id.clone()))
    );
}
