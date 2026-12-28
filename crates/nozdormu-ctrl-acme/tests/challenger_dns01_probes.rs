#![allow(clippy::unwrap_used, clippy::expect_used, clippy::too_many_lines)]
//! Gate 2 Orthogonal Challenger adversarial probes for `SelfHostedDns01Solver` (`nozdormu-ctrl-acme`):
//! - `CNAME` delegation loops (`A -> B -> A`) and chains exceeding the `16`-hop limit (vs `15`-hop boundary)
//! - External `CNAME` delegation targeting unmanaged zones, suffix-spoofed domains, and disabled zones
//! - `IPv4` / `IPv6` subjects and invalid/overlong `FQDN` rejection
//! - `CleanupReaper` orphan `TXT` lease cleanup verification on quorum `ACK` timeout, explicit node
//!   rejection, and zero-node failures

#[path = "../../nozdormu-ctrl-pki/tests/support/mod.rs"]
mod support;

use std::collections::{HashMap, HashSet};
use std::convert::Infallible;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::{Bytes, BytesMut};
use http::{Method, Request};
use hyper::body::{Body, Frame};
use hyper_util::rt::{TokioExecutor, TokioIo};
use lers::proto::{ChallengeToken, JwkThumbprint, SubjectId};
use lers::solver::{
    ChallengeContext, ChallengeSolver as _, CleanupReaper, ReaperOptions, SolverError,
};
use nozdormu_ctrl_acme::{SelfHostedDns01Solver, ZoneLocator};
use nozdormu_ctrl_hub::{
    ChallengeQuorumPolicy, DnsSyncSink, HubServer, HubServerConfig, HubTlsIdentity, WatchHub,
    WatchHubConfig,
};
use nozdormu_ctrl_pki::{ClusterCa, ClusterCaConfig};
use nozdormu_ctrl_store::{CtrlStore, EnvelopeCipher, RedbCtrlStore};
use nozdormu_proto::tls::cluster_mtls_provider;
use nozdormu_proto::{
    CtrlToDnsFrame, DEFAULT_MAX_FRAME_BYTES, Dns01ChallengeLease, Dns01ChallengeOp,
    DnsClusterSnapshot, DnsRevisionEvent, DnsToCtrlFrame, DnsZoneConfig, DnsZoneId,
    GslbHealthSnapshot, NodeId, Revision, TenantId, encode_frame, try_decode_frame,
};
use rustls::ClientConfig;
use rustls::RootCertStore;
use rustls::pki_types::pem::PemObject as _;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use tempfile::TempDir;
use tokio::net::{TcpStream, UdpSocket};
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

struct StatefulChallengeSink {
    active: Mutex<HashMap<String, Dns01ChallengeLease>>,
    history: Mutex<Vec<(String, Dns01ChallengeOp)>>,
}

impl StatefulChallengeSink {
    fn new() -> Self {
        Self {
            active: Mutex::new(HashMap::new()),
            history: Mutex::new(Vec::new()),
        }
    }

    fn active_count(&self) -> usize {
        self.active.lock().unwrap().len()
    }

    fn history_len(&self) -> usize {
        self.history.lock().unwrap().len()
    }
}

impl DnsSyncSink for StatefulChallengeSink {
    fn apply_snapshot(&self, _snapshot: DnsClusterSnapshot) {}
    fn apply_delta_batch(&self, _from: Revision, _to: Revision, _events: Vec<DnsRevisionEvent>) {}
    fn apply_health_snapshot(&self, _health: GslbHealthSnapshot) {}
    fn apply_dns01_challenge(
        &self,
        challenge_id: &str,
        op: &Dns01ChallengeOp,
    ) -> Result<(), String> {
        self.history
            .lock()
            .unwrap()
            .push((challenge_id.to_owned(), op.clone()));
        let mut active = self.active.lock().unwrap();
        match op {
            Dns01ChallengeOp::Upsert(lease) => {
                active.insert(challenge_id.to_owned(), lease.clone());
            }
            Dns01ChallengeOp::Remove { challenge_id: id } => {
                active.remove(id);
            }
        }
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

async fn spawn_cname_map_stub_dns(
    cnames: HashMap<String, String>,
) -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = socket.local_addr().unwrap();
    let task = tokio::spawn(async move {
        let mut buf = [0u8; 1024];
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
            let mut resp = Vec::with_capacity(512);
            resp.extend_from_slice(&pkt[0..2]); // ID
            let rd = pkt[2] & 0x01;
            resp.push(0x80 | rd);
            resp.push(0x80); // NOERROR

            if qtype == 5
                && let Some(target) = cnames.get(&qname)
            {
                resp.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT=1
                resp.extend_from_slice(&1u16.to_be_bytes()); // ANCOUNT=1
                resp.extend_from_slice(&0u16.to_be_bytes());
                resp.extend_from_slice(&0u16.to_be_bytes());
                resp.extend_from_slice(&pkt[12..qname_end + 4]);
                resp.extend_from_slice(&encode_dns_name_wire(&qname));
                resp.extend_from_slice(&5u16.to_be_bytes()); // CNAME
                resp.extend_from_slice(&1u16.to_be_bytes()); // IN
                resp.extend_from_slice(&60u32.to_be_bytes());
                let target_wire = encode_dns_name_wire(target);
                resp.extend_from_slice(&u16::try_from(target_wire.len()).unwrap().to_be_bytes());
                resp.extend_from_slice(&target_wire);
            } else {
                resp.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT=1
                resp.extend_from_slice(&0u16.to_be_bytes()); // ANCOUNT=0
                resp.extend_from_slice(&0u16.to_be_bytes());
                resp.extend_from_slice(&0u16.to_be_bytes());
                resp.extend_from_slice(&pkt[12..qname_end + 4]);
            }
            let _ = socket.send_to(&resp, peer).await;
        }
    });
    (addr, task)
}

fn zone_cfg(id: &str, origin: &str, enabled: bool) -> DnsZoneConfig {
    DnsZoneConfig {
        id: DnsZoneId::new(id),
        tenant_id: TenantId::new("t-acme"),
        origin: origin.to_owned(),
        primary_ns: format!("ns1.{origin}"),
        admin_mbox: format!("hostmaster.{origin}"),
        soa_serial: 1,
        refresh_secs: 3600,
        retry_secs: 600,
        expire_secs: 86400,
        minimum_ttl_secs: 60,
        ns_records: vec![format!("ns1.{origin}")],
        dnssec_enabled: false,
        enabled,
    }
}

async fn setup_hub_with_zones(
    zones: Vec<DnsZoneConfig>,
) -> (
    TempDir,
    Arc<dyn CtrlStore>,
    Arc<ClusterCa>,
    WatchHub,
    HubTlsIdentity,
    nozdormu_ctrl_hub::HubServerHandle,
) {
    let dir = TempDir::new().unwrap();
    let store: Arc<dyn CtrlStore> = Arc::new(
        RedbCtrlStore::open(dir.path().join("dns01-probe.redb"))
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
    for z in zones {
        store.upsert_dns_zone(z).await.unwrap();
    }

    let signed_srv = ca
        .sign_server_cert(
            "nozdormu-ctrl-hub",
            &["localhost".to_owned(), "127.0.0.1".to_owned()],
            90,
        )
        .unwrap();
    let tls_identity = HubTlsIdentity::from_pem(signed_srv.chain_pem, signed_srv.key_pem);

    let hub = WatchHub::new(
        Arc::clone(&store),
        cipher,
        Arc::clone(&ca),
        WatchHubConfig {
            revision_poll_interval: Duration::from_millis(50),
            ..WatchHubConfig::default()
        },
    );
    let handle = HubServer::new(
        hub.clone(),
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

    (dir, store, ca, hub, tls_identity, handle)
}

async fn connect_dns_node(
    addr: SocketAddr,
    ca_pem: &str,
    node_cert_pem: &str,
    node_key_pem: &str,
    node_id: &str,
) -> (mpsc::Sender<DnsToCtrlFrame>, mpsc::Receiver<CtrlToDnsFrame>) {
    let mut roots = RootCertStore::empty();
    for c in CertificateDer::pem_slice_iter(ca_pem.as_bytes()) {
        roots.add(c.unwrap()).unwrap();
    }
    let certs: Vec<CertificateDer<'static>> =
        CertificateDer::pem_slice_iter(node_cert_pem.as_bytes())
            .map(|c| c.unwrap())
            .collect();
    let key = PrivateKeyDer::from_pem_slice(node_key_pem.as_bytes()).unwrap();
    let mut cfg = ClientConfig::builder_with_provider(cluster_mtls_provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(roots)
        .with_client_auth_cert(certs, key)
        .unwrap();
    cfg.alpn_protocols = vec![b"h2".to_vec()];

    let connector = TlsConnector::from(Arc::new(cfg));
    let tcp = TcpStream::connect(addr).await.unwrap();
    let tls = connector
        .connect(ServerName::try_from("localhost").unwrap(), tcp)
        .await
        .unwrap();
    let (mut sender, conn) =
        hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(tls))
            .await
            .unwrap();
    tokio::spawn(async move {
        let _ = conn.await;
    });

    let (raw_tx, raw_rx) = mpsc::channel::<Bytes>(32);
    let req = Request::builder()
        .method(Method::POST)
        .uri("/hub/v1/dns-stream")
        .header("content-type", nozdormu_proto::framing::WATCH_CONTENT_TYPE)
        .body(ChannelBody { rx: raw_rx })
        .unwrap();
    let mut resp = sender.send_request(req).await.unwrap();
    assert_eq!(resp.status(), http::StatusCode::OK);

    let (frame_tx, mut frame_rx) = mpsc::channel::<DnsToCtrlFrame>(32);
    tokio::spawn(async move {
        while let Some(frame) = frame_rx.recv().await {
            if let Ok(encoded) = encode_frame(&frame)
                && raw_tx.send(Bytes::from(encoded)).await.is_err()
            {
                break;
            }
        }
    });

    let (in_tx, in_rx) = mpsc::channel::<CtrlToDnsFrame>(32);
    tokio::spawn(async move {
        use http_body_util::BodyExt as _;
        let mut buf = BytesMut::new();
        while let Some(Ok(frame)) = resp.body_mut().frame().await {
            if let Ok(data) = frame.into_data() {
                buf.extend_from_slice(&data);
                while let Ok(Some(msg)) =
                    try_decode_frame::<CtrlToDnsFrame>(&mut buf, DEFAULT_MAX_FRAME_BYTES)
                {
                    if in_tx.send(msg).await.is_err() {
                        return;
                    }
                }
            }
        }
    });

    frame_tx
        .send(DnsToCtrlFrame::Hello {
            node_id: NodeId::new(node_id),
            last_seen_rev: Revision::ZERO,
            capabilities: vec!["udp".to_owned()],
        })
        .await
        .unwrap();

    (frame_tx, in_rx)
}

#[tokio::test]
async fn self_hosted_dns01_rejects_cname_loops_over_16_hops_unmanaged_targets_and_bad_subjects() {
    let (_dir, _store, _ca, hub, _tls_id, handle) = setup_hub_with_zones(vec![
        DnsZoneConfig {
            tenant_id: TenantId::new("foreign"),
            ..zone_cfg("z-foreign", "other.dcv.noz.test", true)
        },
        zone_cfg("z-managed", "dcv.noz.test", true),
        zone_cfg("z-disabled", "disabled.noz.test", false),
    ])
    .await;

    let sink = Arc::new(StatefulChallengeSink::new());
    hub.attach_dns_sync_sink(Arc::clone(&sink) as Arc<dyn DnsSyncSink>)
        .await
        .unwrap();

    let mut cnames = HashMap::new();
    // 1. CNAME cycle: loop-a <-> loop-b
    cnames.insert(
        "_acme-challenge.loop-a.ext.test.".to_owned(),
        "_acme-challenge.loop-b.ext.test.".to_owned(),
    );
    cnames.insert(
        "_acme-challenge.loop-b.ext.test.".to_owned(),
        "_acme-challenge.loop-a.ext.test.".to_owned(),
    );

    // 2. Exact 15-hop chain (succeeds): h15-0 -> ... -> h15-14 -> _acme-challenge.dcv.noz.test.
    for i in 0..14 {
        cnames.insert(
            format!("_acme-challenge.hop15-{i}.ext.test."),
            format!("_acme-challenge.hop15-{}.ext.test.", i + 1),
        );
    }
    cnames.insert(
        "_acme-challenge.hop15-14.ext.test.".to_owned(),
        "_acme-challenge.dcv.noz.test.".to_owned(),
    );

    // 3. 16-hop chain (reaches 16-hop limit -> rejected) & 18-hop chain (rejected)
    for i in 0..15 {
        cnames.insert(
            format!("_acme-challenge.hop16-{i}.ext.test."),
            format!("_acme-challenge.hop16-{}.ext.test.", i + 1),
        );
    }
    cnames.insert(
        "_acme-challenge.hop16-15.ext.test.".to_owned(),
        "_acme-challenge.dcv.noz.test.".to_owned(),
    );
    for i in 0..17 {
        cnames.insert(
            format!("_acme-challenge.hop18-{i}.ext.test."),
            format!("_acme-challenge.hop18-{}.ext.test.", i + 1),
        );
    }
    cnames.insert(
        "_acme-challenge.hop18-17.ext.test.".to_owned(),
        "_acme-challenge.dcv.noz.test.".to_owned(),
    );

    // 4. Unauthorized / unmanaged targets:
    //    - completely unmanaged domain
    cnames.insert(
        "_acme-challenge.unmanaged.ext.test.".to_owned(),
        "_acme-challenge.attacker.other.test.".to_owned(),
    );
    //    - suffix-spoofed lookalike (`evil-dcv.noz.test.` vs `dcv.noz.test.`)
    cnames.insert(
        "_acme-challenge.suffix-spoof.ext.test.".to_owned(),
        "_acme-challenge.evil-dcv.noz.test.".to_owned(),
    );
    //    - disabled zone (`disabled.noz.test.`)
    cnames.insert(
        "_acme-challenge.disabled-target.ext.test.".to_owned(),
        "_acme-challenge.disabled.noz.test.".to_owned(),
    );

    cnames.insert(
        "_acme-challenge.foreign.ext.test.".into(),
        "_acme-challenge.other.dcv.noz.test.".into(),
    );
    cnames.insert(
        "_acme-challenge.other.dcv.noz.test.".into(),
        "_acme-challenge.dcv.noz.test.".into(),
    );
    let (stub_addr, stub_task) = spawn_cname_map_stub_dns(cnames).await;
    let locator = Arc::new(ZoneLocator::with_nameservers(&[stub_addr]).unwrap());
    let reaper = CleanupReaper::spawn(ReaperOptions::default());
    let solver = SelfHostedDns01Solver::new(hub.clone(), reaper.clone(), "t-acme".into())
        .with_ttl_secs(60)
        .with_zone_locator(locator);

    let thumb = JwkThumbprint::from_digest(&[0x77; 32]);

    // Check 15-hop boundary succeeds cleanly and cleans up on release.
    {
        let ctx15 = ChallengeContext::new(
            SubjectId::try_new("hop15-0.ext.test").unwrap(),
            ChallengeToken::try_new("tok-hop15-0123456789abcdef").unwrap(),
            &thumb,
        );
        let lease15 = solver.present(&ctx15).await.unwrap();
        assert_eq!(sink.active_count(), 1);
        lease15.release().await.unwrap();
        assert_eq!(sink.active_count(), 0);
    }
    let baseline_history = sink.history_len();

    // All adversarial CNAME cases MUST fail with SolverError::Dns and emit ZERO commands to sink!
    for (label, domain) in [
        ("CNAME loop A->B->A", "loop-a.ext.test"),
        ("tenant crossing", "foreign.ext.test"),
        ("foreign subzone", "other.dcv.noz.test"),
        ("16-hop CNAME chain", "hop16-0.ext.test"),
        ("18-hop CNAME chain", "hop18-0.ext.test"),
        ("unmanaged zone delegation", "unmanaged.ext.test"),
        ("suffix-spoofed delegation", "suffix-spoof.ext.test"),
        ("disabled zone delegation", "disabled-target.ext.test"),
    ] {
        let ctx = ChallengeContext::new(
            SubjectId::try_new(domain).unwrap(),
            ChallengeToken::try_new("tok-reject-0123456789abcdef").unwrap(),
            &thumb,
        );
        let err = solver.present(&ctx).await.unwrap_err();
        assert!(
            matches!(err, SolverError::Dns(_)),
            "{label} must fail with SolverError::Dns, got {err:?}"
        );
        assert_eq!(
            sink.history_len(),
            baseline_history,
            "{label} must NOT emit any Dns01ChallengeCommand"
        );
        assert_eq!(sink.active_count(), 0);
    }

    // IP subjects (IPv4 & IPv6) MUST fail with UnsupportedSubject.
    for ip_str in ["192.0.2.1", "2001:db8::1"] {
        let ctx = ChallengeContext::new(
            SubjectId::try_new(ip_str).unwrap(),
            ChallengeToken::try_new("tok-ip-0123456789abcdef").unwrap(),
            &thumb,
        );
        let err = solver.present(&ctx).await.unwrap_err();
        assert!(
            matches!(err, SolverError::UnsupportedSubject { .. }),
            "IP `{ip_str}` must return UnsupportedSubject, got {err:?}"
        );
    }

    // Invalid FQDN syntax rejected at SubjectId construction, and overlong domain (>253 when
    // prefixed with `_acme-challenge.`) rejected cleanly without panic in `present`.
    for bad in [
        "",
        ".",
        "bad..domain.test",
        "-leading-dash.test",
        "has space.test",
    ] {
        assert!(
            SubjectId::try_new(bad).is_err(),
            "SubjectId::try_new must reject `{bad}`"
        );
    }
    let long_domain = format!(
        "{}.{}.{}.{}.dcv.noz.test",
        "a".repeat(60),
        "b".repeat(60),
        "c".repeat(60),
        "d".repeat(50)
    );
    assert!(long_domain.len() <= 253);
    let long_subject = SubjectId::try_new(&long_domain).unwrap();
    let long_ctx = ChallengeContext::new(
        long_subject,
        ChallengeToken::try_new("tok-long-0123456789abcdef").unwrap(),
        &thumb,
    );
    let long_err = solver.present(&long_ctx).await.unwrap_err();
    assert!(
        !long_err.to_string().is_empty(),
        "overlong _acme-challenge.<domain> must fail cleanly"
    );

    reaper.flush().await;
    assert_eq!(sink.active_count(), 0);

    stub_task.abort();
    handle.shutdown().await;
}

#[tokio::test]
async fn self_hosted_dns01_quorum_timeout_rejection_and_no_nodes_trigger_cleanup_without_orphans() {
    // Part A: Zero connected DNS nodes and no embedded-dns -> immediate error, reaper clean.
    {
        let (_dir, _store, _ca, hub, _tls_id, handle) =
            setup_hub_with_zones(vec![zone_cfg("z1", "noz.test", true)]).await;
        let reaper = CleanupReaper::spawn(ReaperOptions::default());
        let solver = SelfHostedDns01Solver::new(hub.clone(), reaper.clone(), "t-acme".into())
            .with_ack_timeout(Duration::from_millis(80));
        let mut rx = hub.subscribe_dns_frames();
        let thumb = JwkThumbprint::from_digest(&[0x11; 32]);
        let ctx = ChallengeContext::new(
            SubjectId::try_new("app.noz.test").unwrap(),
            ChallengeToken::try_new("tok-nonodes-0123456789abcdef").unwrap(),
            &thumb,
        );
        let err = solver.present(&ctx).await.unwrap_err();
        assert!(matches!(err, SolverError::Dns(_)), "got {err:?}");
        reaper.flush().await;
        // Must have a Remove frame emitted by CleanupReaper cleanup (and no uncleaned Upsert)
        let mut saw_upsert = false;
        let mut saw_remove = false;
        while let Ok(frame) = rx.try_recv() {
            if let CtrlToDnsFrame::Dns01ChallengeCommand { op, .. } = frame {
                match op {
                    Dns01ChallengeOp::Upsert(_) => saw_upsert = true,
                    Dns01ChallengeOp::Remove { .. } => saw_remove = true,
                }
            }
        }
        assert!(!saw_upsert, "no-nodes failure must not emit Upsert");
        assert!(saw_remove, "CleanupReaper must still run cleanup cleanly");
        handle.shutdown().await;
    }

    // Part B: Quorum ACK timeout with attached stateful DnsSyncSink + silent external DNS node.
    // The pre-created ChallengeLease MUST trigger CleanupReaper to remove the TXT lease from both
    // the sink (no orphan TXT!) and send Remove to the silent DNS node.
    {
        let (_dir, _store, ca, hub, _tls_id, handle) =
            setup_hub_with_zones(vec![zone_cfg("z2", "timeout.noz.test", true)]).await;

        let sink = Arc::new(StatefulChallengeSink::new());
        hub.attach_dns_sync_sink(Arc::clone(&sink) as Arc<dyn DnsSyncSink>)
            .await
            .unwrap();

        let silent_id = NodeId::new("dns-silent-1");
        let jt = ca
            .issue_join_token(Some(silent_id.clone()), nozdormu_proto::NodeRole::Dns, 300)
            .await
            .unwrap();
        let (request, enrolled_key) = support::prepare(
            &ca,
            &silent_id,
            nozdormu_proto::NodeRole::Dns,
            jt.raw_token.expose_secret(),
        );
        let enrolled = ca.enroll_node(request).await.unwrap();
        let (_tx, mut dns_rx) = connect_dns_node(
            handle.mtls_addr(),
            &enrolled.cluster_ca_pem,
            &enrolled.node_cert_pem,
            enrolled_key.expose_secret(),
            "dns-silent-1",
        )
        .await;

        // Wait until dns-silent-1 is registered and receives initial FullSnapshot
        let mut registered = false;
        for _ in 0..40 {
            if hub.is_dns_node_connected(&silent_id).await {
                registered = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
        assert!(registered);
        let first = tokio::time::timeout(Duration::from_secs(2), dns_rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert!(matches!(first, CtrlToDnsFrame::FullSnapshot(_)));

        let reaper = CleanupReaper::spawn(ReaperOptions::default());
        let solver = SelfHostedDns01Solver::new(hub.clone(), reaper.clone(), "t-acme".into())
            .with_quorum(ChallengeQuorumPolicy::RequireAllConnected)
            .with_ack_timeout(Duration::from_millis(120));

        let thumb = JwkThumbprint::from_digest(&[0x22; 32]);
        let ctx = ChallengeContext::new(
            SubjectId::try_new("*.timeout.noz.test").unwrap(),
            ChallengeToken::try_new("tok-timeout-0123456789abcdef").unwrap(),
            &thumb,
        );

        let err = solver.present(&ctx).await.unwrap_err();
        assert!(
            matches!(err, SolverError::PropagationTimeout { .. }),
            "expected PropagationTimeout on silent node, got {err:?}"
        );

        // Flush CleanupReaper so async Remove finishes deterministically
        reaper.flush().await;
        assert_eq!(
            sink.active_count(),
            0,
            "CleanupReaper must remove TXT lease from local sink so zero orphans remain"
        );

        let mut upserted_ids = HashSet::new();
        let mut removed_ids = HashSet::new();
        for _ in 0..10 {
            match tokio::time::timeout(Duration::from_millis(100), dns_rx.recv()).await {
                Ok(Some(CtrlToDnsFrame::Dns01ChallengeCommand { challenge_id, op })) => match op {
                    Dns01ChallengeOp::Upsert(_) => {
                        upserted_ids.insert(challenge_id);
                    }
                    Dns01ChallengeOp::Remove { challenge_id: rid } => {
                        removed_ids.insert(rid);
                    }
                },
                Ok(Some(_)) => {}
                _ => {
                    if !upserted_ids.is_empty() && upserted_ids == removed_ids {
                        break;
                    }
                }
            }
        }
        assert_eq!(upserted_ids.len(), 1);
        assert_eq!(
            upserted_ids, removed_ids,
            "every upserted challenge_id must receive a matching Remove on timeout"
        );

        handle.shutdown().await;
    }

    // Part C: Explicit rejection (ok=false) from one of two DNS nodes fails fast and cleans up sink & nodes.
    {
        let (_dir, _store, ca, hub, _tls_id, handle) =
            setup_hub_with_zones(vec![zone_cfg("z3", "reject.noz.test", true)]).await;
        let sink = Arc::new(StatefulChallengeSink::new());
        hub.attach_dns_sync_sink(Arc::clone(&sink) as Arc<dyn DnsSyncSink>)
            .await
            .unwrap();

        let reject_id = NodeId::new("dns-reject-1");
        let jt = ca
            .issue_join_token(Some(reject_id.clone()), nozdormu_proto::NodeRole::Dns, 300)
            .await
            .unwrap();
        let (request, enrolled_key) = support::prepare(
            &ca,
            &reject_id,
            nozdormu_proto::NodeRole::Dns,
            jt.raw_token.expose_secret(),
        );
        let enrolled = ca.enroll_node(request).await.unwrap();
        let (dns_tx, mut dns_rx) = connect_dns_node(
            handle.mtls_addr(),
            &enrolled.cluster_ca_pem,
            &enrolled.node_cert_pem,
            enrolled_key.expose_secret(),
            "dns-reject-1",
        )
        .await;
        for _ in 0..40 {
            if hub.is_dns_node_connected(&reject_id).await {
                break;
            }
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
        let _ = dns_rx.recv().await; // FullSnapshot

        let reaper = CleanupReaper::spawn(ReaperOptions::default());
        let solver = SelfHostedDns01Solver::new(hub.clone(), reaper.clone(), "t-acme".into())
            .with_quorum(ChallengeQuorumPolicy::RequireAllConnected)
            .with_ack_timeout(Duration::from_secs(5));

        let responder = tokio::spawn(async move {
            let mut saw_remove = false;
            for _ in 0..10 {
                if let Ok(Some(CtrlToDnsFrame::Dns01ChallengeCommand { challenge_id, op })) =
                    tokio::time::timeout(Duration::from_secs(2), dns_rx.recv()).await
                {
                    match op {
                        Dns01ChallengeOp::Upsert(_) => {
                            let _ = dns_tx
                                .send(nozdormu_proto::DnsToCtrlFrame::Dns01ChallengeAck {
                                    challenge_id,
                                    ok: false,
                                    error: Some("simulated write failure".to_owned()),
                                })
                                .await;
                        }
                        Dns01ChallengeOp::Remove { .. } => {
                            saw_remove = true;
                            break;
                        }
                    }
                }
            }
            saw_remove
        });

        let thumb = JwkThumbprint::from_digest(&[0x33; 32]);
        let ctx = ChallengeContext::new(
            SubjectId::try_new("www.reject.noz.test").unwrap(),
            ChallengeToken::try_new("tok-reject-node-0123456789").unwrap(),
            &thumb,
        );
        let err = tokio::time::timeout(Duration::from_secs(1), solver.present(&ctx))
            .await
            .expect("node rejection must fail fast without waiting 5s timeout")
            .unwrap_err();
        assert!(matches!(err, SolverError::Dns(_)), "got {err:?}");

        reaper.flush().await;
        assert_eq!(sink.active_count(), 0);
        assert!(responder.await.unwrap(), "node must receive Remove cleanup");

        handle.shutdown().await;
    }
}
