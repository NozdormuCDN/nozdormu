//! QUIC v1 / HTTP/3 over real, ephemeral IPv4 loopback sockets. Each worker is
//! another invocation of this test binary unless the pinned pair test is selected.
#![cfg(unix)]
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, UdpSocket};
use std::os::fd::{AsFd, OwnedFd};
use std::os::unix::net::{UnixDatagram, UnixStream};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::time::Duration;

use bytes::{Buf as _, Bytes};
use nozdormu_edge_h3::generation::{Admissions, Dispatcher, Owner, drain_worker, worker_endpoint};
use nozdormu_edge_h3::{bind_h3_endpoint, build_quic_server_config, serve_h3_endpoint};
use nozdormu_edge_proxy::{
    BoxFuture, IngressProtocol, PipelineContext, ProxyHooks, ProxyPipeline, ServerDrainConfig,
    SiteTable,
};
use nozdormu_edge_tls::{
    CertRoutingTable, SniCertRouter, TlsIngressState, certified_key_from_pem_strs,
};
use nozdormu_edge_upstream::{BoxBody, UpstreamPoolManager};
use nozdormu_proto::{
    CachePolicyConfig, CompressionConfig, EdgeSiteConfig, EdgeUpstreamPoolConfig,
    HealthCheckConfig, IpAclConfig, LbPolicy, SiteId, SiteWafBinding, TenantId, UpstreamEndpoint,
    UpstreamPoolId,
};
use quinn::{Connection, Endpoint};
use rustls::crypto::aws_lc_rs;
use rustls::pki_types::{CertificateDer, pem::PemObject as _};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, watch};
use tokio::time::timeout;

#[cfg(target_os = "linux")]
#[path = "generation_loopback/pair.rs"]
mod pair;

const HOST: &str = "h3.example.com";
const LIMIT: Duration = Duration::from_secs(15);

fn identity() -> (TlsIngressState, CertificateDer<'static>) {
    let (server, ca) = nozdormu_test_pki::server([HOST]);
    let key = certified_key_from_pem_strs(server.chain.pem(), server.key_pem()).unwrap();
    let der = CertificateDer::from_pem_slice(ca.as_bytes()).unwrap();
    let mut table = CertRoutingTable::new();
    table
        .insert_subject(HOST, key)
        .expect("valid test identity");
    let router = Arc::new(SniCertRouter::with_table(table));
    (TlsIngressState::new(router).unwrap(), der)
}

// Test-only response evidence: the origin supplies no identity fields. Read
// the real pipeline context after proxying, never client-provided headers.
struct ObservedPeer;

impl ProxyHooks for ObservedPeer {
    fn after_upstream<'a>(
        &'a self,
        ctx: &'a mut PipelineContext<'_>,
        response: &'a mut http::Response<BoxBody>,
    ) -> BoxFuture<'a, ()> {
        assert_eq!(ctx.conn.protocol, IngressProtocol::Http3);
        assert_eq!(ctx.client_ip, ctx.conn.client_addr.ip());
        response
            .headers_mut()
            .insert("g2-peer", ctx.conn.client_addr.to_string().parse().unwrap());
        response
            .headers_mut()
            .insert("g2-front", ctx.conn.local_addr.to_string().parse().unwrap());
        Box::pin(async {})
    }
}

fn pipeline(tls_state: &TlsIngressState, origin_addr: SocketAddr) -> Arc<ProxyPipeline> {
    assert_eq!(origin_addr.ip(), std::net::Ipv4Addr::LOCALHOST);
    let upstreams = Arc::new(
        UpstreamPoolManager::from_configs(&[EdgeUpstreamPoolConfig {
            id: UpstreamPoolId::new("origin"),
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
        }])
        .unwrap(),
    );

    let pipeline = Arc::new(
        ProxyPipeline::new(upstreams, tls_state.challenges().clone())
            .with_hooks(Arc::new(ObservedPeer)),
    );
    pipeline.reload_sites(SiteTable::from_sites(&[EdgeSiteConfig {
        automatic_https: std::collections::BTreeMap::new(),
        id: SiteId::new("s1"),
        tenant_id: TenantId::new("t1"),
        hosts: vec!["h3.example.com".to_owned()],
        upstream_pool: UpstreamPoolId::new("origin"),
        origin_shield: None,
        cache_policy: CachePolicyConfig {
            enabled: false,
            ..Default::default()
        },
        rules: Vec::new(),
        acl: IpAclConfig::default(),
        rate_limit: None,
        url_auth: None,
        compression: CompressionConfig::default(),
        waf: SiteWafBinding::default(),
        h3_alt_svc: true,
    }]));

    pipeline
}

fn serve(
    endpoint: &Endpoint,
    tls: &TlsIngressState,
    origin: SocketAddr,
) -> (watch::Sender<bool>, tokio::task::JoinHandle<()>) {
    let (tx, rx) = watch::channel(false);
    let task = tokio::spawn(serve_h3_endpoint(
        endpoint.clone(),
        pipeline(tls, origin),
        rx,
        ServerDrainConfig {
            drain_timeout: Duration::from_secs(3),
        },
    ));
    (tx, task)
}

fn socket() -> UdpSocket {
    let udp = UdpSocket::bind("127.0.0.1:0").unwrap();
    udp.set_nonblocking(true).unwrap();
    udp
}

// stdin inherits the datagram socket. A separate duplex control stream on
// stdout carries the test origin port, readiness, certificate and counts.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "private child entry point; invoked explicitly with private channels by rollout tests"]
async fn generation_worker() {
    let channel = UnixDatagram::from(std::io::stdin().as_fd().try_clone_to_owned().unwrap());
    let mut out = UnixStream::from(std::io::stdout().as_fd().try_clone_to_owned().unwrap());
    let mut port = [0; 2];
    out.read_exact(&mut port).unwrap();
    let origin = SocketAddr::from(([127, 0, 0, 1], u16::from_be_bytes(port)));
    let (tls, cert) = identity();
    let server =
        build_quic_server_config(&tls, Some(std::net::Ipv4Addr::LOCALHOST.into())).unwrap();
    let (owner, endpoint, drain) = worker_endpoint(channel, server).await.unwrap();
    let (shutdown, task) = serve(&endpoint, &tls, origin);
    writeln!(out, "\nG2 {} {}", owner.instance(), cert.len()).unwrap();
    out.write_all(&cert).unwrap();
    out.flush().unwrap();
    timeout(LIMIT, drain).await.unwrap().unwrap();
    drain_worker(&endpoint, LIMIT).await.unwrap();
    assert_eq!(endpoint.open_connections(), 0);
    shutdown.send(true).unwrap();
    task.await.unwrap();
    let stats = endpoint.stats();
    assert_eq!(stats.refused_handshakes, 0);
    assert_eq!(stats.ignored_handshakes, 0);
    writeln!(out, "\nG2 idle {}", stats.accepted_handshakes).unwrap();
}

enum Event {
    Ready(u64, CertificateDer<'static>),
    Idle(u64),
}

struct Process {
    child: Child,
    owner: Owner,
    #[cfg(target_os = "linux")]
    shard: u16,
    events: mpsc::Receiver<Event>,
    origin: TcpListener,
    cert: CertificateDer<'static>,
}

impl Drop for Process {
    fn drop(&mut self) {
        if !matches!(self.child.try_wait(), Ok(Some(_))) {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }
}

impl Process {
    async fn start(control: &Admissions, shard: u16) -> Self {
        Self::launch(
            control,
            shard,
            Command::new(std::env::current_exe().unwrap()),
        )
        .await
    }

    async fn launch(control: &Admissions, shard: u16, mut program: Command) -> Self {
        let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let (owner, channel) = control.register(shard).unwrap();
        let (mut parent, child_control) = UnixStream::pair().unwrap();
        parent
            .write_all(&origin.local_addr().unwrap().port().to_be_bytes())
            .unwrap();
        let child = program
            .args(["--exact", "generation_worker", "--ignored", "--nocapture"])
            .stdin(Stdio::from(OwnedFd::from(channel)))
            .stdout(Stdio::from(OwnedFd::from(child_control)))
            .spawn()
            .unwrap();
        let mut stdout = BufReader::new(parent);
        let (tx, events) = mpsc::channel(2);
        std::thread::spawn(move || {
            loop {
                let mut line = String::new();
                if stdout.read_line(&mut line).unwrap() == 0 {
                    break;
                }
                let Some(rest) = line.strip_prefix("G2 ") else {
                    continue;
                };
                let (label, count) = rest.trim().split_once(' ').unwrap();
                let event = if label == "idle" {
                    Event::Idle(count.parse().unwrap())
                } else {
                    let mut der = vec![0; count.parse().unwrap()];
                    stdout.read_exact(&mut der).unwrap();
                    Event::Ready(label.parse().unwrap(), der.into())
                };
                if tx.blocking_send(event).is_err() {
                    break;
                }
            }
        });
        let mut process = Self {
            child,
            owner,
            #[cfg(target_os = "linux")]
            shard,
            events,
            origin,
            cert: Vec::new().into(),
        };
        assert!(!control.switch(Some(owner)));
        let Some(Event::Ready(instance, cert)) = process.events.recv().await else {
            panic!("worker did not become ready")
        };
        process.cert = cert;
        assert!(control.ready(owner, instance));
        process
    }

    async fn drain(&mut self, control: &Admissions) {
        while !control.begin_drain(self.owner) {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(!control.switch(Some(self.owner)));
    }

    async fn exited(&mut self, control: &Admissions, handshakes: u64) -> u64 {
        let Some(Event::Idle(count)) = self.events.recv().await else {
            panic!("no clean drain")
        };
        assert_eq!(count, handshakes);
        while self.child.try_wait().unwrap().is_none() {
            tokio::task::yield_now().await;
        }
        assert!(self.child.wait().unwrap().success());
        assert!(control.confirm_idle(self.owner));
        assert!(!control.switch(Some(self.owner)));
        count
    }
}

struct Transfer {
    client: Endpoint,
    conn: Connection,
    driver: tokio::task::JoinHandle<()>,
    sender: h3::client::SendRequest<h3_quinn::OpenStreams, Bytes>,
    stream: h3::client::RequestStream<h3_quinn::BidiStream<Bytes>, Bytes>,
    origin: TcpStream,
    connection_id: usize,
    stream_id: h3::quic::StreamId,
    bytes_before: u64,
    body: Vec<u8>,
}

async fn read_part(
    stream: &mut h3::client::RequestStream<h3_quinn::BidiStream<Bytes>, Bytes>,
    expected: &[u8],
) -> Vec<u8> {
    let mut body = Vec::new();
    while body.len() < expected.len() {
        let mut buf = stream.recv_data().await.unwrap().expect("early EOF");
        body.extend_from_slice(&buf.copy_to_bytes(buf.remaining()));
    }
    assert_eq!(body, expected);
    body
}

async fn accept_get(origin: &TcpListener, path: &str) -> TcpStream {
    let (mut tcp, _) = origin.accept().await.unwrap();
    let mut reader = tokio::io::BufReader::new(&mut tcp);
    let mut line = String::new();
    reader.read_line(&mut line).await.unwrap();
    assert!(line.starts_with(&format!("GET /{path} ")));
    let mut forwarded = false;
    while line != "\r\n" {
        line.clear();
        assert!(reader.read_line(&mut line).await.unwrap() > 0);
        if line.to_ascii_lowercase().starts_with("x-forwarded-for:") {
            assert!(!forwarded);
            assert_eq!(line.trim().split_once(':').unwrap().1.trim(), "127.0.0.1");
            forwarded = true;
        }
    }
    assert!(forwarded);
    tcp
}

fn check_context(response: &http::Response<()>, client: &Endpoint, front: SocketAddr) {
    assert_eq!(response.status(), 200);
    assert_eq!(
        response.headers()["g2-peer"],
        client.local_addr().unwrap().to_string()
    );
    assert_eq!(response.headers()["g2-front"], front.to_string());
}

impl Transfer {
    async fn start(front: SocketAddr, cert: CertificateDer<'static>, origin: &TcpListener) -> Self {
        let mut transfer = Self::open(front, cert, origin).await;
        transfer.read_prefix().await;
        transfer
    }

    async fn open(front: SocketAddr, cert: CertificateDer<'static>, origin: &TcpListener) -> Self {
        let mut roots = rustls::RootCertStore::empty();
        roots.add(cert).unwrap();
        let mut tls =
            rustls::ClientConfig::builder_with_provider(Arc::new(aws_lc_rs::default_provider()))
                .with_protocol_versions(&[&rustls::version::TLS13])
                .unwrap()
                .with_root_certificates(roots)
                .with_no_client_auth();
        tls.alpn_protocols = vec![b"h3".to_vec()];
        tls.resumption = rustls::client::Resumption::disabled();
        let crypto = quinn::crypto::rustls::QuicClientConfig::try_from(tls).unwrap();
        let mut client = Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
        client.set_default_client_config(quinn::ClientConfig::new(Arc::new(crypto)));
        let conn = client.connect(front, HOST).unwrap().await.unwrap();
        let connection_id = conn.stable_id();
        let (mut driver, mut sender) = h3::client::new(h3_quinn::Connection::new(conn.clone()))
            .await
            .unwrap();
        let driver = tokio::spawn(async move {
            let _ = std::future::poll_fn(|cx| driver.poll_close(cx)).await;
        });
        let request = http::Request::get("https://h3.example.com/object")
            .body(())
            .unwrap();
        let mut stream = sender.send_request(request).await.unwrap();
        let stream_id = stream.id();
        stream.finish().await.unwrap();
        let tcp = accept_get(origin, "object").await;
        let bytes_before = conn.stats().udp_rx.bytes;
        Self {
            client,
            conn,
            driver,
            sender,
            stream,
            origin: tcp,
            connection_id,
            stream_id,
            bytes_before,
            body: Vec::new(),
        }
    }

    async fn read_prefix(&mut self) {
        self.origin
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 12\r\nConnection: close\r\n\r\nbefore")
            .await
            .unwrap();
        check_context(
            &self.stream.recv_response().await.unwrap(),
            &self.client,
            self.conn.remote_address(),
        );
        self.body = read_part(&mut self.stream, b"before").await;
        self.bytes_before = self.conn.stats().udp_rx.bytes;
    }

    async fn rebind(&mut self, origin: &TcpListener) {
        while self.conn.stats().frame_rx.new_connection_id == 0 {
            tokio::task::yield_now().await;
        }
        let previous = self.client.local_addr().unwrap();
        let retired = self.conn.stats().frame_tx.retire_connection_id;
        self.client.rebind(socket()).unwrap();
        assert_ne!(self.client.local_addr().unwrap(), previous);
        while self.conn.stats().frame_tx.retire_connection_id <= retired
            || self.conn.stats().frame_rx.path_challenge == 0
        {
            tokio::task::yield_now().await;
        }

        let request = http::Request::get("https://h3.example.com/current")
            .body(())
            .unwrap();
        let mut probe = self.sender.send_request(request).await.unwrap();
        assert_ne!(probe.id(), self.stream_id);
        probe.finish().await.unwrap();
        let mut tcp = accept_get(origin, "current").await;
        tcp.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
            .await
            .unwrap();
        check_context(
            &probe.recv_response().await.unwrap(),
            &self.client,
            self.conn.remote_address(),
        );
        read_part(&mut probe, b"ok").await;
        assert!(probe.recv_data().await.unwrap().is_none());
    }

    async fn finish(mut self) {
        self.complete().await;
        self.close().await;
    }

    async fn complete(&mut self) {
        self.origin.write_all(b"-after").await.unwrap();
        self.body
            .extend(read_part(&mut self.stream, b"-after").await);
        assert!(self.stream.recv_data().await.unwrap().is_none());
        assert_eq!(self.stream.id(), self.stream_id);
        assert_eq!(self.conn.stable_id(), self.connection_id);
        assert!(self.conn.close_reason().is_none());
        assert_eq!(self.client.stats().outgoing_handshakes, 1);
        let stats = self.conn.stats();
        assert_eq!(stats.frame_rx.reset_stream, 0);
        assert_eq!(stats.frame_tx.reset_stream, 0);
        assert!(stats.udp_rx.bytes > self.bytes_before);
    }

    async fn close(self) {
        drop(self.stream);
        drop(self.sender);
        self.driver.await.unwrap();
        self.client.wait_idle().await;
    }
}

#[tokio::test]
async fn successful_cutover_drains_a_while_b_stays_live() {
    timeout(LIMIT, async {
        let dispatcher = Dispatcher::bind().await.unwrap();
        let front = dispatcher.local_addr().unwrap();
        let control = dispatcher.admissions();
        let relay = tokio::spawn(dispatcher.run());
        let mut a = Process::start(&control, 0).await;
        assert!(control.switch(Some(a.owner)));
        let mut old = Transfer::start(front, a.cert.clone(), &a.origin).await;
        let mut b = Process::start(&control, 1).await;
        assert!(control.switch(Some(b.owner)));
        let new = Transfer::start(front, b.cert.clone(), &b.origin).await;
        a.drain(&control).await;
        old.rebind(&a.origin).await;
        old.finish().await;
        a.exited(&control, 1).await;
        // Removing A moves B to another slot; its pre-existing stream must survive.
        new.finish().await;
        assert!(control.switch(None));
        b.drain(&control).await;
        b.exited(&control, 1).await;
        relay.abort();
        assert!(relay.await.unwrap_err().is_cancelled());
    })
    .await
    .expect("drain timed out");
}

#[tokio::test]
async fn generation_cutover_and_rollback() {
    timeout(LIMIT, async {
        let dispatcher = Dispatcher::bind().await.unwrap();
        let front = dispatcher.local_addr().unwrap();
        let control = dispatcher.admissions();
        let relay = tokio::spawn(dispatcher.run());
        let mut a = Process::start(&control, 0).await;
        assert!(control.switch(Some(a.owner)));
        let mut old = Transfer::start(front, a.cert.clone(), &a.origin).await;
        let mut b = Process::start(&control, 1).await;
        assert_ne!(a.child.id(), b.child.id());
        assert!(!control.begin_drain(a.owner));
        assert!(control.switch(Some(b.owner)));
        let new = Transfer::start(front, b.cert.clone(), &b.origin).await;
        old.rebind(&a.origin).await;
        // Simulate a failed rollout decision after B has real in-flight work.
        assert!(control.rollback(b.owner, a.owner));
        assert!(!control.rollback(b.owner, a.owner));
        let back = Transfer::start(front, a.cert.clone(), &a.origin).await;
        b.drain(&control).await;
        assert!(
            timeout(Duration::from_millis(50), b.events.recv())
                .await
                .is_err()
        );
        new.finish().await;
        b.exited(&control, 1).await;
        old.finish().await;
        assert!(control.switch(None));
        a.drain(&control).await;
        back.finish().await;
        a.exited(&control, 2).await;
        relay.abort();
        assert!(relay.await.unwrap_err().is_cancelled());
    })
    .await
    .expect("cutover timed out");
}

#[tokio::test]
async fn overlapping_streams_keep_distinct_peers_through_slot_removal() {
    timeout(LIMIT, async {
        let dispatcher = Dispatcher::bind().await.unwrap();
        let front = dispatcher.local_addr().unwrap();
        let control = dispatcher.admissions();
        let relay = tokio::spawn(dispatcher.run());
        let mut a = Process::start(&control, 0).await;
        assert!(control.switch(Some(a.owner)));
        let mut old = Vec::new();
        for _ in 0..3 {
            old.push(Transfer::start(front, a.cert.clone(), &a.origin).await);
        }
        let mut b = Process::start(&control, 0).await;
        assert!(control.switch(Some(b.owner)));
        let mut new = Vec::new();
        for _ in 0..3 {
            new.push(Transfer::start(front, b.cert.clone(), &b.origin).await);
        }
        let peers: std::collections::HashSet<_> = old
            .iter()
            .chain(&new)
            .map(|t| t.client.local_addr().unwrap())
            .collect();
        assert_eq!(peers.len(), 6);
        a.drain(&control).await;
        for mut transfer in old {
            transfer.rebind(&a.origin).await;
            transfer.finish().await;
        }
        a.exited(&control, 3).await;
        for mut transfer in new {
            transfer.rebind(&b.origin).await;
            transfer.finish().await;
        }
        assert!(control.switch(None));
        b.drain(&control).await;
        b.exited(&control, 3).await;
        relay.abort();
        assert!(relay.await.unwrap_err().is_cancelled());
        assert!(UdpSocket::bind(front).is_ok());
    })
    .await
    .expect("overlap timed out");
}

#[tokio::test]
async fn default_endpoint_requires_compatibility_drain_not_cid_takeover() {
    timeout(LIMIT, async {
        let (tls, cert) = identity();
        let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let endpoint = bind_h3_endpoint(socket(), &tls).unwrap();
        let (shutdown, task) = serve(&endpoint, &tls, origin.local_addr().unwrap());
        let transfer = Transfer::start(endpoint.local_addr().unwrap(), cert, &origin).await;
        let failure = drain_worker(&endpoint, Duration::from_millis(50))
            .await
            .unwrap_err();
        assert_eq!(failure.kind(), std::io::ErrorKind::TimedOut);
        assert_eq!(endpoint.open_connections(), 1);
        transfer.finish().await;
        drain_worker(&endpoint, LIMIT).await.unwrap();
        assert_eq!(endpoint.stats().accepted_handshakes, 1);
        shutdown.send(true).unwrap();
        task.await.unwrap();
    })
    .await
    .expect("legacy drain timed out");
}
