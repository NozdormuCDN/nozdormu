#![allow(clippy::unwrap_used)]

use std::cell::Cell;
use std::fs;
use std::net::Ipv4Addr;
use std::pin::{Pin, pin};
use std::sync::mpsc;
use std::task::{Context, Waker};
use std::time::Duration;

use nozdormu_dns_geo::GeoEngine;
use nozdormu_dns_gslb::QueryContext;
use nozdormu_dns_wire::{DnsMessage, DnsQuestion, RCode, RData, RecordType};
use nozdormu_proto::{
    DnsRecordConfig, DnsRecordData, DnsRecordId, DnsZoneConfig, DnsZoneId, GslbEndpoint,
    GslbEndpointHealth, GslbPoolConfig, GslbPoolId, HealthCheckConfig, TenantId,
};

use super::*;

// Only the scoped writer thread stops inside the real commit callback. Timeouts bound
// failures; channel handshakes and a single explicit poll establish the interleaving.
thread_local! {
    static SAVE_GATE: Cell<Option<(mpsc::Sender<()>, mpsc::Receiver<()>)>> = const { Cell::new(None) };
}
const TIMEOUT: Duration = Duration::from_secs(10);

pub(super) fn pause_before_save() {
    if let Some((entered, resume)) = SAVE_GATE.take() {
        entered.send(()).unwrap();
        resume.recv_timeout(TIMEOUT).unwrap();
    }
}

fn assert_pending(update: Pin<&mut impl Future<Output = ()>>) {
    assert!(
        update
            .poll(&mut Context::from_waker(Waker::noop()))
            .is_pending()
    );
}

fn during_save<T: Send, R>(
    write: impl Future<Output = T> + Send,
    check: impl FnOnce() -> R,
) -> (T, R) {
    let (entered_tx, entered_rx) = mpsc::channel();
    let (resume_tx, resume_rx) = mpsc::channel();
    let runtime = tokio::runtime::Handle::current();
    std::thread::scope(move |scope| {
        let writer = scope.spawn(move || {
            SAVE_GATE.set(Some((entered_tx, resume_rx)));
            runtime.block_on(write)
        });
        entered_rx.recv_timeout(TIMEOUT).unwrap();
        let observed = check();
        resume_tx.send(()).unwrap();
        (writer.join().unwrap(), observed)
    })
}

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

fn snapshot(rev: u64) -> DnsClusterSnapshot {
    let tenant_id = TenantId::new("tenant");
    let zone_id = DnsZoneId::new("zone");
    DnsClusterSnapshot {
        revision: Revision::new(rev),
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
        health: Some(health(rev, 10)),
    }
}

fn answer(engine: &AuthoritativeEngine) -> (Revision, u64, RData) {
    let query = DnsMessage::new_query(
        1,
        DnsQuestion::new("www.agent.test".parse().unwrap(), RecordType::A),
    );
    let response = engine.resolve(&query, QueryContext::new(Ipv4Addr::LOCALHOST.into()));
    assert_eq!(response.header.rcode, RCode::NoError);
    assert_eq!(response.answers.len(), 1);
    (
        engine.revision(),
        engine.health_snapshot().timestamp_ms,
        response.answers[0].rdata.clone(),
    )
}

async fn setup(dir: &tempfile::TempDir) -> DnsStateApplier {
    let applier = DnsStateApplier::new(
        Arc::new(AuthoritativeEngine::new(Arc::new(GeoEngine::new()))),
        Arc::new(DnsSnapshotCipher::generate().unwrap()),
        dir.path().join("snapshot.enc"),
    );
    applier.apply_full_snapshot(snapshot(1)).await.unwrap();
    applier
}

#[tokio::test]
async fn health_waiting_for_full_save_wins_after_publication() {
    let dir = tempfile::tempdir().unwrap();
    let applier = setup(&dir).await;
    let original = answer(&applier.engine);
    let mut update = pin!(applier.apply_health_snapshot(health(3, 20)));
    let (result, during) = during_save(applier.apply_full_snapshot(snapshot(2)), || {
        assert_pending(update.as_mut());
        answer(&applier.engine)
    });
    let rev = result.unwrap();
    assert_eq!(rev, Revision::new(2));
    let committed = fs::read(&applier.snapshot_enc_path).unwrap();
    assert_eq!(
        applier.snapshot_cipher.open(&committed).unwrap(),
        snapshot(2)
    );
    update.await;
    let mut expected = snapshot(2);
    expected.health = Some(health(3, 20));
    assert_eq!(*applier.current.lock().await, Some(expected));
    assert_eq!(
        answer(&applier.engine),
        (rev, 3, RData::A(Ipv4Addr::new(192, 0, 2, 20)))
    );
    assert_eq!(during, original);
    assert_eq!(fs::read(&applier.snapshot_enc_path).unwrap(), committed);
}

#[tokio::test]
async fn cancelling_health_waiting_for_current_has_no_side_effects() {
    let dir = tempfile::tempdir().unwrap();
    let applier = setup(&dir).await;
    let original = answer(&applier.engine);
    let committed = fs::read(&applier.snapshot_enc_path).unwrap();
    let guard = applier.current.lock().await;
    {
        let mut update = pin!(applier.apply_health_snapshot(health(3, 20)));
        assert_pending(update.as_mut());
    }
    drop(guard);
    assert_eq!(*applier.current.lock().await, Some(snapshot(1)));
    assert_eq!(answer(&applier.engine), original);
    assert_eq!(fs::read(&applier.snapshot_enc_path).unwrap(), committed);
}

#[tokio::test]
async fn health_waiting_for_failed_delta_is_included_on_retry() {
    let dir = tempfile::tempdir().unwrap();
    let applier = setup(&dir).await;
    let original = answer(&applier.engine);
    let path = &applier.snapshot_enc_path;
    let committed = fs::read(path).unwrap();
    let saved = dir.path().join("saved.enc");
    fs::rename(path, &saved).unwrap();
    fs::create_dir(path).unwrap();
    let delta = || {
        applier.apply_delta_batch(
            Revision::new(1),
            Revision::new(2),
            vec![DnsRevisionEvent {
                revision: Revision::new(2),
                timestamp_ms: 2,
                op: DnsConfigDeltaOp::DeleteGeoOverride("old".to_owned()),
            }],
        )
    };
    let mut update = pin!(applier.apply_health_snapshot(health(3, 20)));
    let (result, during) = during_save(delta(), || {
        assert_pending(update.as_mut());
        answer(&applier.engine)
    });
    assert!(matches!(result, Err(AgentError::IoPath { path: failed, .. }) if &failed == path));
    fs::remove_dir(path).unwrap();
    fs::rename(saved, path).unwrap();
    assert_eq!(during, original);
    assert_eq!(answer(&applier.engine), original);
    update.await;
    assert_eq!(applier.current_revision().await, Revision::new(1));
    let live = RData::A(Ipv4Addr::new(192, 0, 2, 20));
    assert_eq!(answer(&applier.engine), (Revision::new(1), 3, live.clone()));
    assert_eq!(fs::read(path).unwrap(), committed);
    assert_eq!(delta().await.unwrap(), Revision::new(2));
    let mut expected = snapshot(2);
    expected.health = Some(health(3, 20));
    assert_eq!(
        applier.snapshot_cipher.load_snapshot(path).unwrap(),
        Some(expected.clone())
    );
    assert_eq!(*applier.current.lock().await, Some(expected));
    assert_eq!(answer(&applier.engine), (Revision::new(2), 3, live));
}
