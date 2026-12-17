//! Run individual stages in fresh processes via G4-dns/compat-roundtrip/run.py.
#![allow(clippy::unwrap_used)]

use std::{fs, net::Ipv4Addr, path::Path, sync::Arc};

use nozdormu_dns_agent::{AgentError, DnsSnapshotCipher, DnsStateApplier};
use nozdormu_dns_geo::GeoEngine;
use nozdormu_dns_gslb::{AuthoritativeEngine, QueryContext};
use nozdormu_dns_wire::{DnsMessage, DnsQuestion, RCode, RData, RecordType};
use nozdormu_proto::{
    DnsClusterSnapshot, DnsConfigDeltaOp, DnsRecordConfig, DnsRecordData, DnsRecordId,
    DnsRevisionEvent, DnsZoneConfig, DnsZoneId, GslbEndpoint, GslbEndpointHealth,
    GslbHealthSnapshot, GslbPoolConfig, GslbPoolId, HealthCheckConfig, Revision, TenantId,
};

const SNAPSHOT: &str = "dns_snapshot.enc";
const KEY: &str = "dns_snapshot.key";
const INTERRUPTED: &str = ".dns_snapshot.enc.tmp.0000000000000001";

fn health(timestamp_ms: u64, live: u8) -> GslbHealthSnapshot {
    GslbHealthSnapshot {
        timestamp_ms,
        endpoints: [10, 20]
            .into_iter()
            .map(|id| GslbEndpointHealth {
                pool_id: GslbPoolId::new("pool"),
                endpoint_id: id.to_string(),
                node_id: None,
                healthy: id == live,
                active_conns: 0,
                max_conns: 100,
                error_5xx_rate_bps: 0,
                rtt_ms: 5,
            })
            .collect(),
    }
}

fn baseline() -> DnsClusterSnapshot {
    let tenant_id = TenantId::new("tenant");
    let zone_id = DnsZoneId::new("zone");
    DnsClusterSnapshot {
        revision: Revision::new(1),
        zones: vec![DnsZoneConfig {
            id: zone_id.clone(),
            tenant_id: tenant_id.clone(),
            origin: "agent.test".to_owned(),
            primary_ns: "ns.agent.test".to_owned(),
            admin_mbox: "hostmaster.agent.test".to_owned(),
            soa_serial: 1,
            refresh_secs: 3600,
            retry_secs: 600,
            expire_secs: 86400,
            minimum_ttl_secs: 60,
            ns_records: vec!["ns.agent.test".to_owned()],
            dnssec_enabled: false,
            enabled: true,
        }],
        records: vec![DnsRecordConfig {
            id: DnsRecordId::new("www"),
            zone_id,
            tenant_id: tenant_id.clone(),
            name: "www".to_owned(),
            ttl: 60,
            geo_view: None,
            asn_filter: vec![],
            enabled: true,
            data: DnsRecordData::GslbPool {
                pool_id: GslbPoolId::new("pool"),
                synthesize_https: false,
                https_alpn: vec![],
                https_port: None,
            },
        }],
        gslb_pools: vec![GslbPoolConfig {
            id: GslbPoolId::new("pool"),
            tenant_id,
            endpoints: [10, 20]
                .into_iter()
                .map(|id| GslbEndpoint {
                    id: id.to_string(),
                    ipv4: Some(Ipv4Addr::new(192, 0, 2, id)),
                    ipv6: None,
                    node_id: None,
                    country: None,
                    region: None,
                    lat_e7: 0,
                    lon_e7: 0,
                    asns: vec![],
                    isp_tags: vec![],
                    weight: 100,
                    max_conns: 100,
                    probe_port: None,
                    probe_tls: false,
                    enabled: true,
                })
                .collect(),
            backup_pool_id: None,
            max_answers: 1,
            ttl_secs: 60,
            overload_threshold_bps: 9000,
            error_5xx_threshold_bps: 1000,
            health_check: HealthCheckConfig::default(),
            fail_open: false,
        }],
        dnssec_keys: vec![],
        geo_overrides: vec![],
        health: Some(health(1, 10)),
    }
}

fn expected(rev: u64) -> DnsClusterSnapshot {
    let mut snap = baseline();
    if rev >= 3 {
        snap.zones[0].soa_serial = 2;
        snap.health = Some(health(3, 20));
        for (name, value) in [("upgrade", 30), ("rollback", 40)] {
            snap.records.push(DnsRecordConfig {
                id: DnsRecordId::new(name),
                name: name.to_owned(),
                data: DnsRecordData::A(Ipv4Addr::new(192, 0, 2, value)),
                ..snap.records[0].clone()
            });
            if rev == 3 {
                break;
            }
        }
    }
    snap.revision = Revision::new(rev);
    snap
}

struct Fixture {
    cipher: Arc<DnsSnapshotCipher>,
    engine: Arc<AuthoritativeEngine>,
    applier: DnsStateApplier,
}

impl Fixture {
    fn open(seed: bool) -> Self {
        // Only the driver creates this empty, private working directory.
        assert_eq!(
            fs::read_to_string(".fixture").unwrap(),
            "snapshot-compat-v1"
        );
        assert_eq!(Path::new(KEY).is_file(), !seed);
        assert_eq!(Path::new(SNAPSHOT).is_file(), !seed);
        let cipher = Arc::new(DnsSnapshotCipher::load_or_generate(Path::new(KEY)).unwrap());
        let engine = Arc::new(AuthoritativeEngine::new(Arc::new(GeoEngine::new())));
        let applier =
            DnsStateApplier::new(Arc::clone(&engine), Arc::clone(&cipher), SNAPSHOT.into());
        Self {
            cipher,
            engine,
            applier,
        }
    }

    async fn check(&self, rev: u64) {
        let snap = expected(rev);
        assert_eq!(
            self.cipher
                .load_snapshot(Path::new(SNAPSHOT))
                .unwrap()
                .as_ref(),
            Some(&snap)
        );
        assert_eq!(self.applier.current_revision().await, snap.revision);
        assert_eq!(self.engine.revision(), snap.revision);
        let zones = self.engine.snapshot();
        assert_eq!(zones.zones.len(), 1);
        assert_eq!(zones.zones[&snap.zones[0].id].config, snap.zones[0]);
        let live = self.engine.health_snapshot();
        let health = snap.health.unwrap();
        assert_eq!(live.timestamp_ms, health.timestamp_ms);
        assert_eq!(live.by_endpoint.len(), health.endpoints.len());
        for ep in health.endpoints {
            assert_eq!(live.get(&ep.pool_id, &ep.endpoint_id), Some(&ep));
        }
        for record in snap.records {
            let name = format!("{}.agent.test.", record.name).parse().unwrap();
            let query = DnsMessage::new_query(1, DnsQuestion::new(name, RecordType::A));
            let reply = self
                .engine
                .resolve(&query, QueryContext::new(Ipv4Addr::LOCALHOST.into()));
            assert!(reply.header.aa);
            assert_eq!(reply.header.rcode, RCode::NoError);
            assert_eq!(reply.answers.len(), 1);
            assert_eq!(reply.answers[0].ttl, record.ttl);
            let value = match record.data {
                DnsRecordData::GslbPool { .. } => {
                    Ipv4Addr::new(192, 0, 2, if rev == 1 { 10 } else { 20 })
                }
                DnsRecordData::A(value) => value,
                _ => unreachable!(),
            };
            assert_eq!(reply.answers[0].rdata, RData::A(value));
        }
    }

    async fn restore(&self, rev: u64) {
        let before = fs::read(SNAPSHOT).unwrap();
        let revision = Revision::new(rev);
        assert_eq!(
            self.applier.restore_from_disk().await.unwrap(),
            Some(revision)
        );
        assert_eq!(
            self.applier
                .apply_delta_batch(revision, revision, vec![])
                .await
                .unwrap(),
            revision
        );
        self.check(rev).await;
        assert_eq!(fs::read(SNAPSHOT).unwrap(), before);
    }

    async fn append(&self, from: u64, to: u64) {
        let mut next = expected(to);
        let mut events = vec![];
        if from == 1 {
            self.applier
                .apply_health_snapshot(next.health.take().unwrap())
                .await;
            events.push(DnsRevisionEvent {
                revision: Revision::new(2),
                timestamp_ms: 2,
                op: DnsConfigDeltaOp::UpsertZone(Box::new(next.zones.remove(0))),
            });
        }
        events.push(DnsRevisionEvent {
            revision: next.revision,
            timestamp_ms: to,
            op: DnsConfigDeltaOp::UpsertRecord(Box::new(next.records.pop().unwrap())),
        });
        assert_eq!(
            self.applier
                .apply_delta_batch(Revision::new(from), next.revision, events)
                .await
                .unwrap(),
            next.revision
        );
        self.check(to).await;
    }
}

#[tokio::test]
#[ignore = "requires isolated compatibility driver"]
async fn seed() {
    let f = Fixture::open(true);
    assert_eq!(f.applier.restore_from_disk().await.unwrap(), None);
    assert_eq!(
        f.applier.apply_full_snapshot(baseline()).await.unwrap(),
        Revision::new(1)
    );
    f.check(1).await;
}

#[tokio::test]
#[ignore = "requires isolated compatibility driver"]
async fn upgrade() {
    let f = Fixture::open(false);
    f.restore(1).await;
    f.append(1, 3).await;
    let before = fs::read(SNAPSHOT).unwrap();
    let mut invalid = expected(4);
    invalid.zones[0].origin = "invalid..test".to_owned();
    assert!(matches!(
        f.applier.apply_full_snapshot(invalid).await,
        Err(AgentError::Gslb(_))
    ));
    assert!(matches!(
        f.applier.apply_full_snapshot(baseline()).await,
        Err(AgentError::Gslb(_))
    ));
    assert_eq!(fs::read(SNAPSHOT).unwrap(), before);
    f.check(3).await;
    let sealed = f.cipher.seal(&expected(4)).unwrap();
    fs::write(INTERRUPTED, &sealed[..sealed.len() / 2]).unwrap();
}

#[tokio::test]
#[ignore = "requires isolated compatibility driver"]
async fn rollback() {
    let f = Fixture::open(false);
    let partial = fs::read(INTERRUPTED).unwrap();
    assert!(matches!(
        f.cipher.open(&partial),
        Err(AgentError::Crypto(_))
    ));
    assert!(matches!(
        DnsSnapshotCipher::generate()
            .unwrap()
            .load_snapshot(Path::new(SNAPSHOT)),
        Err(AgentError::Crypto(_))
    ));
    f.restore(3).await;
    f.append(3, 4).await;
}

#[tokio::test]
#[ignore = "requires isolated compatibility driver"]
async fn recover() {
    let f = Fixture::open(false);
    f.restore(4).await;
    f.restore(4).await;
}
