//! Pure-userspace `windlord` mTLS QUIC L7 + L4 relay (`ALPN = "nozdormu-mesh/1"`).
//!
//! Multiplexes three stream kinds over a single pooled mTLS QUIC connection per peer `PoP`:
//! - `0x01`: Streaming L7 HTTP multi-hop relay with loop guards (`hop_budget`, `visited`) and
//!   terminal `MeshTerminalL7Handler` execution (reusing local `CacheEngine` when active).
//! - `0x02`: L4 TCP/TLS bidirectional byte relay preserving TCP half-close (`SendStream::finish`).
//! - `0x03`: L4 UDP flow control stream paired with RFC 9221 QUIC Unreliable Datagrams (falling
//!   back transparently to length-prefixed frames on the control stream for oversized payloads).

use std::collections::HashMap;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::task::{Context, Poll};
use std::time::Duration;

use arc_swap::ArcSwap;
use bytes::{BufMut as _, Bytes, BytesMut};
use http::header::{HeaderName, HeaderValue};
use http::{Method, Request, Response, StatusCode, Uri};
use http_body_util::BodyExt as _;
use hyper::body::{Body, Frame};
use nozdormu_edge_upstream::{
    BoxBody, BoxMeshFuture, MeshL4Io, MeshL7DispatchOutcome, MeshRelayClient,
    MeshTerminalL7Handler, MeshUdpFlow, SendOptions, UpstreamError, UpstreamPoolManager,
    UpstreamResponse, empty_body, with_mesh_direct_only,
};
use nozdormu_proto::{MeshRouteColor, NodeId, UpstreamPoolId};
use parking_lot::Mutex;
use quinn::crypto::rustls::{QuicClientConfig, QuicServerConfig};
use quinn::{
    ClientConfig, Connection, Endpoint, EndpointConfig, RecvStream, SendStream, ServerConfig,
    TokioRuntime, TransportConfig, VarInt,
};
use rustls::RootCertStore;
use rustls::pki_types::pem::PemObject as _;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::server::WebPkiClientVerifier;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::UdpSocket;
use tokio::sync::{Mutex as AsyncMutex, mpsc, watch};
use tokio::task::JoinHandle;
use windlord::quinn::{
    DEFAULT_H3_MAX_WINDOW_BYTES, H3CongestionAlgo, H3TransportOptions, ProbTelemetryCollector,
    build_controller_factory_with_telemetry,
};
use zeroize::Zeroizing;

use crate::cspf::HARD_MAX_RELAY_HOPS;
use crate::error::MeshError;
use crate::probe_lsa::MeshEngineState;

/// Mutual-TLS ALPN protocol negotiated between mesh relay `PoPs`.
pub const MESH_ALPN: &[u8] = b"nozdormu-mesh/1";

/// Stream tag for L7 HTTP streaming relay.
pub const STREAM_KIND_L7: u8 = 0x01;
/// Stream tag for L4 TCP/TLS half-close relay.
pub const STREAM_KIND_L4_TCP: u8 = 0x02;
/// Stream tag for L4 UDP flow control + oversized datagram fallback.
pub const STREAM_KIND_L4_UDP: u8 = 0x03;

const BODY_EOF_SENTINEL: u32 = 0;
const BODY_ERR_SENTINEL: u32 = u32::MAX;
const MAX_FRAME_BYTES: usize = 16 * 1024 * 1024;
const MAX_HEADER_BYTES: usize = 512 * 1024;
const DEFAULT_DATAGRAM_BUF_BYTES: usize = 2 * 1024 * 1024;
const DEFAULT_RELAY_TIMEOUT: Duration = Duration::from_secs(5);
const DEFAULT_SERVER_NAME: &str = "nozdormu-mesh.internal";
const MAX_UDP_FLOW_QUEUE: usize = 256;
const UDP_CONTROL_CLOSE: u32 = 0;

/// PEM-encoded mutual-TLS material used by both server and client sides of [`MeshQuicRelay`].
#[derive(Clone)]
pub struct MeshRelayTlsConfig {
    /// PEM certificate bundle of the trusted mesh cluster CA.
    pub ca_pem: String,
    /// PEM certificate chain presented by this `PoP` node.
    pub cert_pem: String,
    /// PEM private key corresponding to `cert_pem`.
    pub key_pem: Zeroizing<String>,
    /// Optional server name override for outbound TLS verification.
    pub server_name: Option<String>,
    /// Restrict TLS 1.3 key exchange strictly to post-quantum `ML-KEM` groups.
    pub pqc_strict: bool,
}

impl std::fmt::Debug for MeshRelayTlsConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MeshRelayTlsConfig")
            .field("server_name", &self.server_name)
            .field("pqc_strict", &self.pqc_strict)
            .finish_non_exhaustive()
    }
}

/// Wire header sent on `0x01` L7 HTTP relay streams.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct L7RelayRequestHeaderV1 {
    /// Target upstream pool identifier on the terminal exit `PoP`.
    pub pool_id: String,
    /// Original request authority/host.
    pub host: String,
    /// HTTP method string.
    pub method: String,
    /// Origin-form request URI (`path?query`).
    pub uri: String,
    /// Request headers excluding hop-by-hop and public `x-nozdormu-mesh-*` headers.
    pub headers: Vec<(String, Vec<u8>)>,
    /// Remaining downstream hops after the receiving node (`empty` = terminal exit).
    pub remaining_hops: Vec<String>,
    /// Remaining hop budget (decremented at every hop; `0` triggers loop rejection).
    pub hop_budget: u8,
    /// Nodes that have already handled this request (cycle guard).
    pub visited: Vec<String>,
    /// Preserve HTTP/1.1 upgrade semantics at terminal exit.
    pub force_h1: bool,
}

/// Wire response header returned on `0x01` L7 HTTP relay streams.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct L7RelayResponseHeaderV1 {
    /// HTTP status code.
    pub status: u16,
    /// Response headers.
    pub headers: Vec<(String, Vec<u8>)>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct L4TcpRelayHeaderV1 {
    pool_id: String,
    lb_key: String,
    remaining_hops: Vec<String>,
    hop_budget: u8,
    visited: Vec<String>,
    connect_timeout_ms: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct L4TcpRelayAckV1 {
    ok: bool,
    selected_addr: String,
    error: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct L4UdpRelayHeaderV1 {
    flow_id: u32,
    pool_id: String,
    lb_key: String,
    remaining_hops: Vec<String>,
    hop_budget: u8,
    visited: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct L4UdpRelayAckV1 {
    ok: bool,
    peer_flow_id: u32,
    error: String,
}

type DatagramDemuxMap = Arc<Mutex<HashMap<u32, mpsc::Sender<Bytes>>>>;

struct PooledPeerConn {
    conn: Connection,
    demux: DatagramDemuxMap,
    telemetry: Arc<ProbTelemetryCollector>,
}

struct ActiveRelayGuard {
    counter: Arc<AtomicU64>,
}

impl ActiveRelayGuard {
    fn new(counter: &Arc<AtomicU64>) -> Self {
        counter.fetch_add(1, Ordering::Relaxed);
        Self {
            counter: Arc::clone(counter),
        }
    }
}

impl Drop for ActiveRelayGuard {
    fn drop(&mut self) {
        self.counter.fetch_sub(1, Ordering::Relaxed);
    }
}

struct InnerRelayState {
    local_node_id: NodeId,
    engine: Arc<MeshEngineState>,
    upstreams: Arc<UpstreamPoolManager>,
    terminal_l7: ArcSwap<Option<Arc<dyn MeshTerminalL7Handler>>>,
    endpoint: Endpoint,
    client_config: ClientConfig,
    server_name: String,
    outbound_conns: AsyncMutex<HashMap<SocketAddr, Arc<PooledPeerConn>>>,
    next_flow_id: AtomicU32,
    active_relays: Arc<AtomicU64>,
    active_udp_flows: Arc<AtomicU64>,
    total_l7_relayed: AtomicU64,
    total_l4_tcp_relayed: AtomicU64,
    total_l4_udp_relayed: AtomicU64,
    loop_rejections: AtomicU64,
    connect_timeout: Duration,
}

impl std::fmt::Debug for InnerRelayState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("InnerRelayState")
            .field("local_node_id", &self.local_node_id)
            .field("local_addr", &self.endpoint.local_addr().ok())
            .field("active_relays", &self.active_relays.load(Ordering::Relaxed))
            .finish_non_exhaustive()
    }
}

/// Pure-userspace `windlord` mTLS QUIC L7 + L4 relay handle.
#[derive(Clone, Debug)]
pub struct MeshQuicRelay {
    inner: Arc<InnerRelayState>,
    local_addr: SocketAddr,
    shutdown_tx: watch::Sender<bool>,
    accept_task: Arc<Mutex<Option<JoinHandle<()>>>>,
}

impl MeshQuicRelay {
    /// Binds a mutual-TLS QUIC relay endpoint on `bind_addr` using `windlord` congestion control
    /// and RFC 9221 unreliable datagrams.
    ///
    /// # Errors
    ///
    /// Returns [`MeshError`] if TLS credentials are invalid or the UDP socket cannot be bound.
    pub fn bind(
        bind_addr: SocketAddr,
        local_node_id: NodeId,
        engine: Arc<MeshEngineState>,
        upstreams: Arc<UpstreamPoolManager>,
        tls: &MeshRelayTlsConfig,
    ) -> Result<Self, MeshError> {
        let server_cfg = build_quic_server_config(tls)?;
        let client_cfg = build_quic_client_config(tls)?;
        let std_udp = std::net::UdpSocket::bind(bind_addr)
            .map_err(|e| MeshError::Config(format!("failed to bind QUIC relay socket: {e}")))?;
        std_udp
            .set_nonblocking(true)
            .map_err(|e| MeshError::Config(format!("set_nonblocking failed: {e}")))?;
        let local_addr = std_udp
            .local_addr()
            .map_err(|e| MeshError::Config(format!("local_addr failed: {e}")))?;

        let endpoint = Endpoint::new(
            EndpointConfig::default(),
            Some(server_cfg),
            std_udp,
            Arc::new(TokioRuntime),
        )
        .map_err(|e| MeshError::Config(format!("QUIC endpoint creation failed: {e}")))?;

        let inner = Arc::new(InnerRelayState {
            local_node_id,
            engine,
            upstreams,
            terminal_l7: ArcSwap::from_pointee(None),
            endpoint: endpoint.clone(),
            client_config: client_cfg,
            server_name: tls
                .server_name
                .clone()
                .unwrap_or_else(|| DEFAULT_SERVER_NAME.to_owned()),
            outbound_conns: AsyncMutex::new(HashMap::new()),
            next_flow_id: AtomicU32::new(1),
            active_relays: Arc::new(AtomicU64::new(0)),
            active_udp_flows: Arc::new(AtomicU64::new(0)),
            total_l7_relayed: AtomicU64::new(0),
            total_l4_tcp_relayed: AtomicU64::new(0),
            total_l4_udp_relayed: AtomicU64::new(0),
            loop_rejections: AtomicU64::new(0),
            connect_timeout: DEFAULT_RELAY_TIMEOUT,
        });

        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
        let accept_inner = Arc::clone(&inner);
        let accept_task = tokio::spawn(async move {
            loop {
                tokio::select! {
                    changed = shutdown_rx.changed() => {
                        if changed.is_err() || *shutdown_rx.borrow() {
                            break;
                        }
                    }
                    incoming = endpoint.accept() => {
                        let Some(inc) = incoming else {
                            break;
                        };
                        let conn_inner = Arc::clone(&accept_inner);
                        tokio::spawn(async move {
                            match inc.await {
                                Ok(conn) => serve_inbound_connection(conn_inner, conn).await,
                                Err(err) => {
                                    tracing::debug!(error = %err, "mesh relay inbound QUIC accept failed");
                                }
                            }
                        });
                    }
                }
            }
        });

        Ok(Self {
            inner,
            local_addr,
            shutdown_tx,
            accept_task: Arc::new(Mutex::new(Some(accept_task))),
        })
    }

    /// Returns the actual bound UDP socket address.
    #[must_use]
    pub const fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Installs the terminal exit L7 handler (typically `Arc<ProxyPipeline>`).
    pub fn set_terminal_l7_handler(&self, handler: Option<Arc<dyn MeshTerminalL7Handler>>) {
        self.inner.terminal_l7.store(Arc::new(handler));
    }

    /// Returns the current number of active relayed L7/L4 streams and flows.
    #[must_use]
    pub fn active_relays(&self) -> u64 {
        self.inner.active_relays.load(Ordering::Relaxed)
    }

    /// Returns the current number of active L4 UDP relay flows on this node.
    #[must_use]
    pub fn active_udp_flows(&self) -> u64 {
        self.inner.active_udp_flows.load(Ordering::Relaxed)
    }

    /// Returns the cumulative number of relayed L7 requests handled.
    #[must_use]
    pub fn total_l7_relayed(&self) -> u64 {
        self.inner.total_l7_relayed.load(Ordering::Relaxed)
    }

    /// Returns the cumulative number of relayed L4 TCP streams handled.
    #[must_use]
    pub fn total_l4_tcp_relayed(&self) -> u64 {
        self.inner.total_l4_tcp_relayed.load(Ordering::Relaxed)
    }

    /// Returns the cumulative number of relayed L4 UDP flows handled.
    #[must_use]
    pub fn total_l4_udp_relayed(&self) -> u64 {
        self.inner.total_l4_udp_relayed.load(Ordering::Relaxed)
    }

    /// Returns the cumulative number of loop/hop-budget rejections.
    #[must_use]
    pub fn loop_rejections(&self) -> u64 {
        self.inner.loop_rejections.load(Ordering::Relaxed)
    }

    /// Sends a crafted `0x01` L7 header directly to `peer_addr` and reads its response header.
    ///
    /// Intended for integration tests verifying loop-guard rejection.
    ///
    /// # Errors
    ///
    /// Returns [`MeshError`] if connection or framing fails.
    pub async fn send_l7_raw_header(
        &self,
        peer_addr: SocketAddr,
        header: &L7RelayRequestHeaderV1,
    ) -> Result<L7RelayResponseHeaderV1, MeshError> {
        let pooled = self
            .inner
            .get_or_connect_peer(None, peer_addr)
            .await
            .map_err(|e| MeshError::Config(e.to_string()))?;
        let (mut send, mut recv) = pooled
            .conn
            .open_bi()
            .await
            .map_err(|e| MeshError::Config(e.to_string()))?;
        send.write_all(&[STREAM_KIND_L7])
            .await
            .map_err(|e| MeshError::Config(e.to_string()))?;
        write_postcard_frame(&mut send, header)
            .await
            .map_err(|e| MeshError::Config(e.to_string()))?;
        send.write_all(&BODY_EOF_SENTINEL.to_be_bytes())
            .await
            .map_err(|e| MeshError::Config(e.to_string()))?;
        let _ = send.finish();
        read_postcard_frame::<L7RelayResponseHeaderV1>(&mut recv, MAX_HEADER_BYTES)
            .await
            .map_err(|e| MeshError::Config(e.to_string()))
    }

    /// Closes the QUIC endpoint and aborts the accept loop.
    pub async fn shutdown(&self) {
        let _ = self.shutdown_tx.send(true);
        self.inner.endpoint.close(VarInt::from_u32(0), b"shutdown");
        let task = self.accept_task.lock().take();
        if let Some(handle) = task {
            handle.abort();
            let _ = handle.await;
        }
    }
}

impl InnerRelayState {
    async fn get_or_connect_peer(
        &self,
        peer_id: Option<&NodeId>,
        addr: SocketAddr,
    ) -> Result<Arc<PooledPeerConn>, UpstreamError> {
        {
            let guard = self.outbound_conns.lock().await;
            if let Some(existing) = guard.get(&addr)
                && existing.conn.close_reason().is_none()
            {
                if let Some(id) = peer_id {
                    let q = existing.telemetry.snapshot().last_cong_q_ema;
                    self.engine.update_peer_windlord(id, q, 0);
                }
                return Ok(Arc::clone(existing));
            }
        }

        let telemetry = Arc::new(ProbTelemetryCollector::new());
        let mut client_cfg = self.client_config.clone();
        client_cfg.transport_config(build_relay_transport_config(Some(Arc::clone(&telemetry))));

        let connecting = self
            .endpoint
            .connect_with(client_cfg, addr, &self.server_name)
            .map_err(|e| UpstreamError::Protocol(format!("mesh QUIC connect error: {e}")))?;
        let conn = tokio::time::timeout(self.connect_timeout, connecting)
            .await
            .map_err(|_| UpstreamError::Timeout)?
            .map_err(|e| UpstreamError::Protocol(format!("mesh QUIC handshake failed: {e}")))?;

        let demux: DatagramDemuxMap = Arc::new(Mutex::new(HashMap::new()));
        spawn_datagram_demux_task(conn.clone(), Arc::clone(&demux));

        let pooled = Arc::new(PooledPeerConn {
            conn,
            demux,
            telemetry,
        });
        let mut guard = self.outbound_conns.lock().await;
        guard.insert(addr, Arc::clone(&pooled));
        Ok(pooled)
    }

    fn resolve_hop_list(&self, hops: &[NodeId]) -> Option<(NodeId, SocketAddr, Vec<String>)> {
        let first = hops.first()?;
        let addr = self.engine.peer_relay_addr(first)?;
        let remaining = hops.iter().skip(1).map(|n| n.as_str().to_owned()).collect();
        Some((first.clone(), addr, remaining))
    }

    fn check_and_record_hop(&self, hop_budget: u8, visited: &mut Vec<String>) -> bool {
        if hop_budget == 0
            || hop_budget > HARD_MAX_RELAY_HOPS + 1
            || visited.iter().any(|v| v == self.local_node_id.as_str())
        {
            self.loop_rejections.fetch_add(1, Ordering::Relaxed);
            return false;
        }
        visited.push(self.local_node_id.as_str().to_owned());
        true
    }
}

impl MeshRelayClient for MeshQuicRelay {
    #[allow(clippy::too_many_lines)]
    fn try_send_l7<'a>(
        &'a self,
        pool_id: &'a UpstreamPoolId,
        host: &'a str,
        color: MeshRouteColor,
        req: Request<BoxBody>,
        opts: SendOptions,
    ) -> BoxMeshFuture<'a, MeshL7DispatchOutcome> {
        Box::pin(async move {
            let candidate_paths: Vec<Vec<NodeId>> = {
                let table = self.inner.engine.route_table();
                let Some(route) = table.lookup_enforced(pool_id, color) else {
                    return MeshL7DispatchOutcome::Bypass(req);
                };
                let mut paths = vec![route.hops.clone()];
                if let Some(standby) = &route.standby_hops
                    && !standby.is_empty()
                {
                    paths.push(standby.clone());
                }
                paths
            };

            let req_head = extract_l7_header(&req, pool_id, host, opts.force_h1);
            let mut last_err: Option<UpstreamError> = None;
            let mut open_stream: Option<(SendStream, RecvStream, String)> = None;

            for hops in &candidate_paths {
                let Some((first_id, first_addr, remaining_hops)) =
                    self.inner.resolve_hop_list(hops)
                else {
                    last_err = Some(UpstreamError::Protocol(
                        "mesh relay peer address missing".to_owned(),
                    ));
                    continue;
                };
                let mut hdr = req_head.clone();
                hdr.remaining_hops = remaining_hops;
                hdr.hop_budget = HARD_MAX_RELAY_HOPS + 1;
                hdr.visited = vec![self.inner.local_node_id.as_str().to_owned()];

                match self
                    .inner
                    .get_or_connect_peer(Some(&first_id), first_addr)
                    .await
                {
                    Ok(pooled) => match pooled.conn.open_bi().await {
                        Ok((mut send, recv)) => {
                            let write_res = async {
                                send.write_all(&[STREAM_KIND_L7])
                                    .await
                                    .map_err(io_to_proto)?;
                                write_postcard_frame(&mut send, &hdr).await
                            }
                            .await;
                            match write_res {
                                Ok(()) => {
                                    open_stream = Some((send, recv, first_id.as_str().to_owned()));
                                    break;
                                }
                                Err(err) => last_err = Some(err),
                            }
                        }
                        Err(err) => {
                            last_err = Some(UpstreamError::Protocol(format!(
                                "mesh open_bi failed: {err}"
                            )));
                        }
                    },
                    Err(err) => last_err = Some(err),
                }
            }

            let Some((mut send, mut recv, first_peer_label)) = open_stream else {
                return MeshL7DispatchOutcome::Fallback {
                    req,
                    error: last_err.unwrap_or_else(|| {
                        UpstreamError::Protocol("no reachable mesh relay peer".to_owned())
                    }),
                };
            };

            let _guard = ActiveRelayGuard::new(&self.inner.active_relays);
            self.inner.total_l7_relayed.fetch_add(1, Ordering::Relaxed);

            let (_parts, body) = req.into_parts();
            let send_task = tokio::spawn(async move {
                let res = write_stream_body(&mut send, body).await;
                let _ = send.finish();
                res
            });

            let resp_hdr =
                match read_postcard_frame::<L7RelayResponseHeaderV1>(&mut recv, MAX_HEADER_BYTES)
                    .await
                {
                    Ok(h) => h,
                    Err(err) => {
                        send_task.abort();
                        return MeshL7DispatchOutcome::Failed(err);
                    }
                };
            drop(send_task);

            let status = StatusCode::from_u16(resp_hdr.status).unwrap_or(StatusCode::BAD_GATEWAY);
            let mut builder = Response::builder().status(status);
            for (k, v) in resp_hdr.headers {
                if let (Ok(name), Ok(val)) = (
                    HeaderName::from_bytes(k.as_bytes()),
                    HeaderValue::from_bytes(&v),
                ) {
                    builder = builder.header(name, val);
                }
            }
            let stream_body = BoxBody::boxed(QuicChunkBody::new(recv, &self.inner.active_relays));
            match builder.body(stream_body) {
                Ok(response) => MeshL7DispatchOutcome::Relayed(UpstreamResponse {
                    response,
                    endpoint_addr: format!("mesh:{first_peer_label}"),
                    is_h2: true,
                }),
                Err(err) => MeshL7DispatchOutcome::Failed(UpstreamError::Protocol(format!(
                    "invalid relayed response headers: {err}"
                ))),
            }
        })
    }

    fn try_dial_l4_tcp<'a>(
        &'a self,
        pool_id: &'a UpstreamPoolId,
        lb_key: &'a str,
        connect_timeout: Option<Duration>,
    ) -> BoxMeshFuture<'a, Option<Result<(Box<dyn MeshL4Io>, String), UpstreamError>>> {
        Box::pin(async move {
            let hops = {
                let table = self.inner.engine.route_table();
                table
                    .lookup_enforced(pool_id, MeshRouteColor::Interactive)
                    .or_else(|| table.lookup_enforced(pool_id, MeshRouteColor::Download))
                    .map(|r| r.hops.clone())?
            };
            let Some((first_id, first_addr, remaining_hops)) = self.inner.resolve_hop_list(&hops)
            else {
                return Some(Err(UpstreamError::Protocol(
                    "mesh L4 TCP relay peer address missing".to_owned(),
                )));
            };
            let res = async {
                let pooled = self
                    .inner
                    .get_or_connect_peer(Some(&first_id), first_addr)
                    .await?;
                let (mut send, mut recv) =
                    pooled.conn.open_bi().await.map_err(|e| {
                        UpstreamError::Protocol(format!("mesh open_bi failed: {e}"))
                    })?;
                let hdr = L4TcpRelayHeaderV1 {
                    pool_id: pool_id.as_str().to_owned(),
                    lb_key: lb_key.to_owned(),
                    remaining_hops,
                    hop_budget: HARD_MAX_RELAY_HOPS + 1,
                    visited: vec![self.inner.local_node_id.as_str().to_owned()],
                    connect_timeout_ms: u32::try_from(
                        connect_timeout.unwrap_or(DEFAULT_RELAY_TIMEOUT).as_millis(),
                    )
                    .unwrap_or(5_000),
                };
                send.write_all(&[STREAM_KIND_L4_TCP])
                    .await
                    .map_err(io_to_proto)?;
                write_postcard_frame(&mut send, &hdr).await?;
                let ack =
                    read_postcard_frame::<L4TcpRelayAckV1>(&mut recv, MAX_HEADER_BYTES).await?;
                if !ack.ok {
                    return Err(UpstreamError::Protocol(format!(
                        "mesh L4 TCP relay rejected: {}",
                        ack.error
                    )));
                }
                self.inner
                    .total_l4_tcp_relayed
                    .fetch_add(1, Ordering::Relaxed);
                let io: Box<dyn MeshL4Io> =
                    Box::new(QuicBiStream::new(send, recv, &self.inner.active_relays));
                Ok((io, ack.selected_addr))
            }
            .await;
            Some(res)
        })
    }

    fn try_open_l4_udp<'a>(
        &'a self,
        pool_id: &'a UpstreamPoolId,
        lb_key: &'a str,
    ) -> BoxMeshFuture<'a, Option<Result<Arc<dyn MeshUdpFlow>, UpstreamError>>> {
        Box::pin(async move {
            let hops = {
                let table = self.inner.engine.route_table();
                table
                    .lookup_enforced(pool_id, MeshRouteColor::Interactive)
                    .or_else(|| table.lookup_enforced(pool_id, MeshRouteColor::Download))
                    .map(|r| r.hops.clone())?
            };
            let Some((first_id, first_addr, remaining_hops)) = self.inner.resolve_hop_list(&hops)
            else {
                return Some(Err(UpstreamError::Protocol(
                    "mesh L4 UDP relay peer address missing".to_owned(),
                )));
            };
            let res = async {
                let pooled = self
                    .inner
                    .get_or_connect_peer(Some(&first_id), first_addr)
                    .await?;
                let (mut send, mut recv) =
                    pooled.conn.open_bi().await.map_err(|e| {
                        UpstreamError::Protocol(format!("mesh open_bi failed: {e}"))
                    })?;
                let flow_id = self
                    .inner
                    .next_flow_id
                    .fetch_add(1, Ordering::Relaxed)
                    .max(1);
                let (dgram_tx, dgram_rx) = mpsc::channel(MAX_UDP_FLOW_QUEUE);
                pooled.demux.lock().insert(flow_id, dgram_tx);

                let hdr = L4UdpRelayHeaderV1 {
                    flow_id,
                    pool_id: pool_id.as_str().to_owned(),
                    lb_key: lb_key.to_owned(),
                    remaining_hops,
                    hop_budget: HARD_MAX_RELAY_HOPS + 1,
                    visited: vec![self.inner.local_node_id.as_str().to_owned()],
                };
                if let Err(err) = async {
                    send.write_all(&[STREAM_KIND_L4_UDP])
                        .await
                        .map_err(io_to_proto)?;
                    write_postcard_frame(&mut send, &hdr).await
                }
                .await
                {
                    pooled.demux.lock().remove(&flow_id);
                    return Err(err);
                }

                let ack = match read_postcard_frame::<L4UdpRelayAckV1>(&mut recv, MAX_HEADER_BYTES)
                    .await
                {
                    Ok(a) if a.ok => a,
                    Ok(a) => {
                        pooled.demux.lock().remove(&flow_id);
                        return Err(UpstreamError::Protocol(format!(
                            "mesh L4 UDP relay rejected: {}",
                            a.error
                        )));
                    }
                    Err(err) => {
                        pooled.demux.lock().remove(&flow_id);
                        return Err(err);
                    }
                };

                self.inner
                    .total_l4_udp_relayed
                    .fetch_add(1, Ordering::Relaxed);
                let flow: Arc<dyn MeshUdpFlow> = Arc::new(QuicUdpFlow::new(
                    pooled.conn.clone(),
                    Arc::clone(&pooled.demux),
                    flow_id,
                    ack.peer_flow_id,
                    send,
                    recv,
                    dgram_rx,
                    &self.inner.active_relays,
                    &self.inner.active_udp_flows,
                ));
                Ok(flow)
            }
            .await;
            Some(res)
        })
    }
}

async fn serve_inbound_connection(state: Arc<InnerRelayState>, conn: Connection) {
    let demux: DatagramDemuxMap = Arc::new(Mutex::new(HashMap::new()));
    spawn_datagram_demux_task(conn.clone(), Arc::clone(&demux));

    while let Ok((send, mut recv)) = conn.accept_bi().await {
        let st = Arc::clone(&state);
        let c = conn.clone();
        let d = Arc::clone(&demux);
        tokio::spawn(async move {
            let mut kind = [0u8; 1];
            if recv.read_exact(&mut kind).await.is_err() {
                return;
            }
            match kind[0] {
                STREAM_KIND_L7 => Box::pin(handle_inbound_l7(st, send, recv)).await,
                STREAM_KIND_L4_TCP => handle_inbound_l4_tcp(st, send, recv).await,
                STREAM_KIND_L4_UDP => handle_inbound_l4_udp(st, c, d, send, recv).await,
                _ => {}
            }
        });
    }
}

#[allow(clippy::too_many_lines)]
async fn handle_inbound_l7(
    state: Arc<InnerRelayState>,
    mut send: SendStream,
    mut recv: RecvStream,
) {
    let Ok(mut hdr) =
        read_postcard_frame::<L7RelayRequestHeaderV1>(&mut recv, MAX_HEADER_BYTES).await
    else {
        return;
    };
    if !state.check_and_record_hop(hdr.hop_budget, &mut hdr.visited) {
        let loop_resp = L7RelayResponseHeaderV1 {
            status: StatusCode::LOOP_DETECTED.as_u16(),
            headers: vec![("content-type".to_owned(), b"text/plain".to_vec())],
        };
        let _ = write_postcard_frame(&mut send, &loop_resp).await;
        let _ = send.write_all(&BODY_EOF_SENTINEL.to_be_bytes()).await;
        let _ = send.finish();
        return;
    }
    hdr.hop_budget = hdr.hop_budget.saturating_sub(1);

    let _guard = ActiveRelayGuard::new(&state.active_relays);
    state.total_l7_relayed.fetch_add(1, Ordering::Relaxed);

    if !hdr.remaining_hops.is_empty() {
        let next_node = NodeId::new(hdr.remaining_hops.remove(0));
        let Some(next_addr) = state.engine.peer_relay_addr(&next_node) else {
            let _ = send_l7_error(&mut send, StatusCode::BAD_GATEWAY).await;
            return;
        };
        let Ok(pooled) = state.get_or_connect_peer(Some(&next_node), next_addr).await else {
            let _ = send_l7_error(&mut send, StatusCode::BAD_GATEWAY).await;
            return;
        };
        let Ok((mut next_send, mut next_recv)) = pooled.conn.open_bi().await else {
            let _ = send_l7_error(&mut send, StatusCode::BAD_GATEWAY).await;
            return;
        };
        if next_send.write_all(&[STREAM_KIND_L7]).await.is_err()
            || write_postcard_frame(&mut next_send, &hdr).await.is_err()
        {
            let _ = send_l7_error(&mut send, StatusCode::BAD_GATEWAY).await;
            return;
        }
        let req_pump = tokio::spawn(async move {
            let _ = pump_chunk_frames(&mut recv, &mut next_send).await;
            let _ = next_send.finish();
        });
        let _ = forward_l7_response_stream(&mut next_recv, &mut send).await;
        let _ = send.finish();
        req_pump.abort();
        return;
    }

    // Terminal exit: build request with streaming body and invoke terminal handler or direct pool.
    let pool_id = UpstreamPoolId::new(hdr.pool_id.clone());
    let method = Method::from_bytes(hdr.method.as_bytes()).unwrap_or(Method::GET);
    let uri = hdr
        .uri
        .parse::<Uri>()
        .unwrap_or_else(|_| Uri::from_static("/"));
    let mut builder = Request::builder().method(method).uri(uri);
    for (k, v) in hdr.headers {
        if k.to_ascii_lowercase().starts_with("x-nozdormu-mesh-") {
            continue;
        }
        if let (Ok(name), Ok(val)) = (
            HeaderName::from_bytes(k.as_bytes()),
            HeaderValue::from_bytes(&v),
        ) {
            builder = builder.header(name, val);
        }
    }
    let req_body = BoxBody::boxed(QuicChunkBody::new(recv, &state.active_relays));
    let Ok(req) = builder.body(req_body) else {
        let _ = send_l7_error(&mut send, StatusCode::BAD_REQUEST).await;
        return;
    };
    let opts = SendOptions {
        force_h1: hdr.force_h1,
        connect_timeout: Some(state.connect_timeout),
    };
    let terminal_opt = state.terminal_l7.load().as_ref().clone();
    let resp_res = Box::pin(with_mesh_direct_only(async {
        if let Some(handler) = terminal_opt {
            handler
                .handle_terminal_l7(&pool_id, &hdr.host, req, opts)
                .await
        } else {
            state
                .upstreams
                .send_request_with_host_direct(&pool_id, &hdr.host, req, opts)
                .await
                .map(|u| u.response)
        }
    }))
    .await;

    match resp_res {
        Ok(resp) => {
            let (parts, body) = resp.into_parts();
            let headers = parts
                .headers
                .iter()
                .map(|(k, v)| (k.as_str().to_owned(), v.as_bytes().to_vec()))
                .collect();
            let resp_hdr = L7RelayResponseHeaderV1 {
                status: parts.status.as_u16(),
                headers,
            };
            if write_postcard_frame(&mut send, &resp_hdr).await.is_ok() {
                let _ = write_stream_body(&mut send, body).await;
            }
            let _ = send.finish();
        }
        Err(_) => {
            let _ = send_l7_error(&mut send, StatusCode::BAD_GATEWAY).await;
        }
    }
}

async fn handle_inbound_l4_tcp(
    state: Arc<InnerRelayState>,
    mut send: SendStream,
    mut recv: RecvStream,
) {
    let Ok(mut hdr) = read_postcard_frame::<L4TcpRelayHeaderV1>(&mut recv, MAX_HEADER_BYTES).await
    else {
        return;
    };
    if !state.check_and_record_hop(hdr.hop_budget, &mut hdr.visited) {
        let _ = write_postcard_frame(
            &mut send,
            &L4TcpRelayAckV1 {
                ok: false,
                selected_addr: String::new(),
                error: "mesh loop detected".to_owned(),
            },
        )
        .await;
        let _ = send.finish();
        return;
    }
    hdr.hop_budget = hdr.hop_budget.saturating_sub(1);

    let _guard = ActiveRelayGuard::new(&state.active_relays);
    state.total_l4_tcp_relayed.fetch_add(1, Ordering::Relaxed);

    if !hdr.remaining_hops.is_empty() {
        let next_node = NodeId::new(hdr.remaining_hops.remove(0));
        let Some(next_addr) = state.engine.peer_relay_addr(&next_node) else {
            let _ = write_l4_tcp_err(&mut send, "missing next hop addr").await;
            return;
        };
        let Ok(pooled) = state.get_or_connect_peer(Some(&next_node), next_addr).await else {
            let _ = write_l4_tcp_err(&mut send, "next hop connect failed").await;
            return;
        };
        let Ok((mut next_send, mut next_recv)) = pooled.conn.open_bi().await else {
            let _ = write_l4_tcp_err(&mut send, "next hop open_bi failed").await;
            return;
        };
        if next_send.write_all(&[STREAM_KIND_L4_TCP]).await.is_err()
            || write_postcard_frame(&mut next_send, &hdr).await.is_err()
        {
            let _ = write_l4_tcp_err(&mut send, "next hop header failed").await;
            return;
        }
        let Ok(ack) =
            read_postcard_frame::<L4TcpRelayAckV1>(&mut next_recv, MAX_HEADER_BYTES).await
        else {
            let _ = write_l4_tcp_err(&mut send, "next hop ack failed").await;
            return;
        };
        if write_postcard_frame(&mut send, &ack).await.is_err() || !ack.ok {
            let _ = send.finish();
            return;
        }
        let mut client_io = QuicHalfClosePair { send, recv };
        let mut next_io = QuicHalfClosePair {
            send: next_send,
            recv: next_recv,
        };
        let _ = tokio::io::copy_bidirectional(&mut client_io, &mut next_io).await;
        return;
    }

    let pool_id = UpstreamPoolId::new(hdr.pool_id);
    let timeout = Some(Duration::from_millis(u64::from(
        hdr.connect_timeout_ms.max(100),
    )));
    match state
        .upstreams
        .dial_tcp_l4_direct(&pool_id, &hdr.lb_key, timeout)
        .await
    {
        Ok((mut tcp, selected_addr)) => {
            if write_postcard_frame(
                &mut send,
                &L4TcpRelayAckV1 {
                    ok: true,
                    selected_addr,
                    error: String::new(),
                },
            )
            .await
            .is_err()
            {
                return;
            }
            let mut client_io = QuicHalfClosePair { send, recv };
            let _ = tokio::io::copy_bidirectional(&mut client_io, &mut tcp).await;
        }
        Err(err) => {
            let _ = write_l4_tcp_err(&mut send, &err.to_string()).await;
        }
    }
}

#[allow(clippy::too_many_lines)]
async fn handle_inbound_l4_udp(
    state: Arc<InnerRelayState>,
    client_conn: Connection,
    client_demux: DatagramDemuxMap,
    mut client_send: SendStream,
    mut client_recv: RecvStream,
) {
    let Ok(mut hdr) =
        read_postcard_frame::<L4UdpRelayHeaderV1>(&mut client_recv, MAX_HEADER_BYTES).await
    else {
        return;
    };
    if !state.check_and_record_hop(hdr.hop_budget, &mut hdr.visited) {
        let _ = write_postcard_frame(
            &mut client_send,
            &L4UdpRelayAckV1 {
                ok: false,
                peer_flow_id: 0,
                error: "mesh loop detected".to_owned(),
            },
        )
        .await;
        let _ = client_send.finish();
        return;
    }
    hdr.hop_budget = hdr.hop_budget.saturating_sub(1);

    let _guard = ActiveRelayGuard::new(&state.active_relays);
    let _udp_guard = ActiveRelayGuard::new(&state.active_udp_flows);
    state.total_l4_udp_relayed.fetch_add(1, Ordering::Relaxed);

    let client_flow_id = hdr.flow_id;
    let local_flow_id = state.next_flow_id.fetch_add(1, Ordering::Relaxed).max(1);
    let (in_tx, mut in_rx) = mpsc::channel::<Bytes>(MAX_UDP_FLOW_QUEUE);
    client_demux.lock().insert(local_flow_id, in_tx);

    if !hdr.remaining_hops.is_empty() {
        let next_node = NodeId::new(hdr.remaining_hops.remove(0));
        let next_result = async {
            let next_addr = state
                .engine
                .peer_relay_addr(&next_node)
                .ok_or_else(|| "missing next hop addr".to_owned())?;
            let pooled = state
                .get_or_connect_peer(Some(&next_node), next_addr)
                .await
                .map_err(|e| e.to_string())?;
            let (mut n_send, mut n_recv) =
                pooled.conn.open_bi().await.map_err(|e| e.to_string())?;
            let next_local_flow = state.next_flow_id.fetch_add(1, Ordering::Relaxed).max(1);
            let (n_tx, n_rx) = mpsc::channel::<Bytes>(MAX_UDP_FLOW_QUEUE);
            pooled.demux.lock().insert(next_local_flow, n_tx);
            hdr.flow_id = next_local_flow;
            if n_send.write_all(&[STREAM_KIND_L4_UDP]).await.is_err()
                || write_postcard_frame(&mut n_send, &hdr).await.is_err()
            {
                pooled.demux.lock().remove(&next_local_flow);
                return Err("next hop UDP header failed".to_owned());
            }
            let ack = read_postcard_frame::<L4UdpRelayAckV1>(&mut n_recv, MAX_HEADER_BYTES)
                .await
                .map_err(|e| e.to_string())?;
            if !ack.ok {
                pooled.demux.lock().remove(&next_local_flow);
                return Err(ack.error);
            }
            Ok((
                pooled,
                next_local_flow,
                ack.peer_flow_id,
                n_send,
                n_recv,
                n_rx,
            ))
        }
        .await;

        let (pooled, next_local_flow, next_peer_flow, mut n_send, mut n_recv, mut n_rx) =
            match next_result {
                Ok(v) => v,
                Err(err) => {
                    client_demux.lock().remove(&local_flow_id);
                    let _ = write_postcard_frame(
                        &mut client_send,
                        &L4UdpRelayAckV1 {
                            ok: false,
                            peer_flow_id: 0,
                            error: err,
                        },
                    )
                    .await;
                    let _ = client_send.finish();
                    return;
                }
            };

        if write_postcard_frame(
            &mut client_send,
            &L4UdpRelayAckV1 {
                ok: true,
                peer_flow_id: local_flow_id,
                error: String::new(),
            },
        )
        .await
        .is_err()
        {
            client_demux.lock().remove(&local_flow_id);
            pooled.demux.lock().remove(&next_local_flow);
            return;
        }

        loop {
            tokio::select! {
                pkt = in_rx.recv() => {
                    let Some(payload) = pkt else { break };
                    if send_udp_payload(&pooled.conn, &mut n_send, next_peer_flow, &payload).await.is_err() {
                        break;
                    }
                }
                ctrl = read_udp_control_packet(&mut client_recv) => {
                    let Ok(Some(payload)) = ctrl else { break };
                    if send_udp_payload(&pooled.conn, &mut n_send, next_peer_flow, &payload).await.is_err() {
                        break;
                    }
                }
                pkt = n_rx.recv() => {
                    let Some(payload) = pkt else { break };
                    if send_udp_payload(&client_conn, &mut client_send, client_flow_id, &payload).await.is_err() {
                        break;
                    }
                }
                ctrl = read_udp_control_packet(&mut n_recv) => {
                    let Ok(Some(payload)) = ctrl else { break };
                    if send_udp_payload(&client_conn, &mut client_send, client_flow_id, &payload).await.is_err() {
                        break;
                    }
                }
            }
        }
        client_demux.lock().remove(&local_flow_id);
        pooled.demux.lock().remove(&next_local_flow);
        let _ = client_send.finish();
        let _ = n_send.finish();
        return;
    }

    // Terminal exit UDP socket.
    let pool_id = UpstreamPoolId::new(hdr.pool_id);
    let sock = match state
        .upstreams
        .bind_l4_udp_direct(&pool_id, &hdr.lb_key)
        .await
    {
        Ok(s) => s,
        Err(err) => {
            client_demux.lock().remove(&local_flow_id);
            let _ = write_postcard_frame(
                &mut client_send,
                &L4UdpRelayAckV1 {
                    ok: false,
                    peer_flow_id: 0,
                    error: err.to_string(),
                },
            )
            .await;
            let _ = client_send.finish();
            return;
        }
    };
    if write_postcard_frame(
        &mut client_send,
        &L4UdpRelayAckV1 {
            ok: true,
            peer_flow_id: local_flow_id,
            error: String::new(),
        },
    )
    .await
    .is_err()
    {
        client_demux.lock().remove(&local_flow_id);
        return;
    }

    run_terminal_udp_loop(
        &sock,
        &client_conn,
        &mut client_send,
        &mut client_recv,
        &mut in_rx,
        client_flow_id,
    )
    .await;
    client_demux.lock().remove(&local_flow_id);
    let _ = client_send.finish();
}

async fn run_terminal_udp_loop(
    sock: &UdpSocket,
    client_conn: &Connection,
    client_send: &mut SendStream,
    client_recv: &mut RecvStream,
    in_rx: &mut mpsc::Receiver<Bytes>,
    client_flow_id: u32,
) {
    let mut recv_buf = vec![0u8; 65_535];
    loop {
        tokio::select! {
            pkt = in_rx.recv() => {
                let Some(payload) = pkt else { break };
                if sock.send(&payload).await.is_err() {
                    break;
                }
            }
            ctrl = read_udp_control_packet(client_recv) => {
                match ctrl {
                    Ok(Some(payload)) => {
                        if sock.send(&payload).await.is_err() {
                            break;
                        }
                    }
                    Ok(None) | Err(_) => break,
                }
            }
            n = sock.recv(&mut recv_buf) => {
                let Ok(len) = n else { break };
                if send_udp_payload(client_conn, client_send, client_flow_id, &recv_buf[..len]).await.is_err() {
                    break;
                }
            }
        }
    }
}

fn spawn_datagram_demux_task(conn: Connection, demux: DatagramDemuxMap) {
    tokio::spawn(async move {
        while let Ok(dgram) = conn.read_datagram().await {
            if dgram.len() < 4 {
                continue;
            }
            let flow_id = u32::from_be_bytes([dgram[0], dgram[1], dgram[2], dgram[3]]);
            let payload = dgram.slice(4..);
            if let Some(tx) = demux.lock().get(&flow_id).cloned() {
                let _ = tx.try_send(payload);
            }
        }
        demux.lock().clear();
    });
}

async fn send_udp_payload(
    conn: &Connection,
    ctrl_send: &mut SendStream,
    peer_flow_id: u32,
    payload: &[u8],
) -> io::Result<usize> {
    let max_dgram = conn.max_datagram_size().unwrap_or(0);
    if max_dgram >= 4 && payload.len() + 4 <= max_dgram {
        let mut frame = BytesMut::with_capacity(4 + payload.len());
        frame.put_u32(peer_flow_id);
        frame.put_slice(payload);
        if conn.send_datagram(frame.freeze()).is_ok() {
            return Ok(payload.len());
        }
    }
    let len_u32 = u32::try_from(payload.len())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "UDP payload too large"))?;
    ctrl_send.write_all(&len_u32.to_be_bytes()).await?;
    ctrl_send.write_all(payload).await?;
    Ok(payload.len())
}

async fn read_udp_control_packet(ctrl_recv: &mut RecvStream) -> io::Result<Option<Bytes>> {
    let mut len_buf = [0u8; 4];
    match ctrl_recv.read_exact(&mut len_buf).await {
        Ok(()) => {}
        Err(quinn::ReadExactError::FinishedEarly(_)) => return Ok(None),
        Err(err) => return Err(io::Error::other(err.to_string())),
    }
    let len = u32::from_be_bytes(len_buf);
    if len == UDP_CONTROL_CLOSE {
        return Ok(None);
    }
    let len_usize = usize::try_from(len)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid UDP frame len"))?;
    if len_usize > 65_535 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "oversized UDP fallback frame",
        ));
    }
    let mut buf = vec![0u8; len_usize];
    ctrl_recv
        .read_exact(&mut buf)
        .await
        .map_err(|e| io::Error::other(e.to_string()))?;
    Ok(Some(Bytes::from(buf)))
}

struct QuicUdpFlow {
    conn: Connection,
    demux: DatagramDemuxMap,
    local_flow_id: u32,
    peer_flow_id: u32,
    ctrl_send: AsyncMutex<SendStream>,
    ctrl_recv: AsyncMutex<RecvStream>,
    dgram_rx: AsyncMutex<mpsc::Receiver<Bytes>>,
    _relay_guard: ActiveRelayGuard,
    _udp_guard: ActiveRelayGuard,
}

impl std::fmt::Debug for QuicUdpFlow {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("QuicUdpFlow")
            .field("local_flow_id", &self.local_flow_id)
            .field("peer_flow_id", &self.peer_flow_id)
            .finish_non_exhaustive()
    }
}

impl QuicUdpFlow {
    #[allow(clippy::too_many_arguments)]
    fn new(
        conn: Connection,
        demux: DatagramDemuxMap,
        local_flow_id: u32,
        peer_flow_id: u32,
        ctrl_send: SendStream,
        ctrl_recv: RecvStream,
        dgram_rx: mpsc::Receiver<Bytes>,
        active_relays: &Arc<AtomicU64>,
        active_udp_flows: &Arc<AtomicU64>,
    ) -> Self {
        Self {
            conn,
            demux,
            local_flow_id,
            peer_flow_id,
            ctrl_send: AsyncMutex::new(ctrl_send),
            ctrl_recv: AsyncMutex::new(ctrl_recv),
            dgram_rx: AsyncMutex::new(dgram_rx),
            _relay_guard: ActiveRelayGuard::new(active_relays),
            _udp_guard: ActiveRelayGuard::new(active_udp_flows),
        }
    }
}

impl Drop for QuicUdpFlow {
    fn drop(&mut self) {
        self.demux.lock().remove(&self.local_flow_id);
        if let Ok(mut send) = self.ctrl_send.try_lock() {
            let _ = send.finish();
        }
        if let Ok(mut recv) = self.ctrl_recv.try_lock() {
            let _ = recv.stop(VarInt::from_u32(0));
        }
    }
}

impl MeshUdpFlow for QuicUdpFlow {
    fn send_packet<'a>(
        &'a self,
        payload: &'a [u8],
    ) -> Pin<Box<dyn std::future::Future<Output = io::Result<usize>> + Send + 'a>> {
        Box::pin(async move {
            let max_dgram = self.conn.max_datagram_size().unwrap_or(0);
            if max_dgram >= 4 && payload.len() + 4 <= max_dgram {
                let mut frame = BytesMut::with_capacity(4 + payload.len());
                frame.put_u32(self.peer_flow_id);
                frame.put_slice(payload);
                if self.conn.send_datagram(frame.freeze()).is_ok() {
                    return Ok(payload.len());
                }
            }
            let mut send = self.ctrl_send.lock().await;
            let len_u32 = u32::try_from(payload.len()).map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidInput, "UDP payload too large")
            })?;
            send.write_all(&len_u32.to_be_bytes()).await?;
            send.write_all(payload).await?;
            Ok(payload.len())
        })
    }

    fn recv_packet<'a>(
        &'a self,
        buf: &'a mut [u8],
    ) -> Pin<Box<dyn std::future::Future<Output = io::Result<usize>> + Send + 'a>> {
        Box::pin(async move {
            let mut dgram_rx = self.dgram_rx.lock().await;
            let mut ctrl_recv = self.ctrl_recv.lock().await;
            let payload = tokio::select! {
                pkt = dgram_rx.recv() => pkt.ok_or_else(|| io::Error::new(io::ErrorKind::UnexpectedEof, "UDP flow closed"))?,
                ctrl = read_udp_control_packet(&mut ctrl_recv) => {
                    ctrl?.ok_or_else(|| io::Error::new(io::ErrorKind::UnexpectedEof, "UDP flow closed"))?
                }
            };
            let copy_len = payload.len().min(buf.len());
            buf[..copy_len].copy_from_slice(&payload[..copy_len]);
            Ok(copy_len)
        })
    }
}

struct QuicBiStream {
    send: SendStream,
    recv: RecvStream,
    _guard: ActiveRelayGuard,
}

impl QuicBiStream {
    fn new(send: SendStream, recv: RecvStream, active_relays: &Arc<AtomicU64>) -> Self {
        Self {
            send,
            recv,
            _guard: ActiveRelayGuard::new(active_relays),
        }
    }
}

impl AsyncRead for QuicBiStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.recv).poll_read(cx, buf)
    }
}

impl AsyncWrite for QuicBiStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.send)
            .poll_write(cx, buf)
            .map_err(|e| io::Error::other(e.to_string()))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.send)
            .poll_flush(cx)
            .map_err(|e| io::Error::other(e.to_string()))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        // Preserve TCP half-close: signal FIN on write-half only without aborting read-half.
        Pin::new(&mut self.send)
            .poll_shutdown(cx)
            .map_err(|e| io::Error::other(e.to_string()))
    }
}

struct QuicHalfClosePair {
    send: SendStream,
    recv: RecvStream,
}

impl AsyncRead for QuicHalfClosePair {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.recv).poll_read(cx, buf)
    }
}

impl AsyncWrite for QuicHalfClosePair {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.send)
            .poll_write(cx, buf)
            .map_err(|e| io::Error::other(e.to_string()))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.send)
            .poll_flush(cx)
            .map_err(|e| io::Error::other(e.to_string()))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.send)
            .poll_shutdown(cx)
            .map_err(|e| io::Error::other(e.to_string()))
    }
}

struct QuicChunkBody {
    rx: mpsc::Receiver<Result<Bytes, UpstreamError>>,
    _guard: ActiveRelayGuard,
}

impl QuicChunkBody {
    fn new(mut recv: RecvStream, active_relays: &Arc<AtomicU64>) -> Self {
        let (tx, rx) = mpsc::channel(32);
        tokio::spawn(async move {
            loop {
                match read_body_chunk(&mut recv).await {
                    ChunkReadOutcome::Data(bytes) => {
                        if tx.send(Ok(bytes)).await.is_err() {
                            break;
                        }
                    }
                    ChunkReadOutcome::Eof => break,
                    ChunkReadOutcome::Err(err) => {
                        let _ = tx.send(Err(err)).await;
                        break;
                    }
                }
            }
        });
        Self {
            rx,
            _guard: ActiveRelayGuard::new(active_relays),
        }
    }
}

impl Body for QuicChunkBody {
    type Data = Bytes;
    type Error = UpstreamError;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        match self.rx.poll_recv(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Some(Ok(bytes))) => Poll::Ready(Some(Ok(Frame::data(bytes)))),
            Poll::Ready(Some(Err(err))) => Poll::Ready(Some(Err(err))),
            Poll::Ready(None) => Poll::Ready(None),
        }
    }
}

enum ChunkReadOutcome {
    Data(Bytes),
    Eof,
    Err(UpstreamError),
}

async fn read_body_chunk(recv: &mut RecvStream) -> ChunkReadOutcome {
    let mut len_buf = [0u8; 4];
    match recv.read_exact(&mut len_buf).await {
        Ok(()) => {}
        Err(quinn::ReadExactError::FinishedEarly(_)) => return ChunkReadOutcome::Eof,
        Err(err) => return ChunkReadOutcome::Err(UpstreamError::Protocol(err.to_string())),
    }
    let len = u32::from_be_bytes(len_buf);
    if len == BODY_EOF_SENTINEL {
        return ChunkReadOutcome::Eof;
    }
    if len == BODY_ERR_SENTINEL {
        return ChunkReadOutcome::Err(UpstreamError::Protocol(
            "mesh relay upstream body error".to_owned(),
        ));
    }
    let len_usize = usize::try_from(len).unwrap_or(usize::MAX);
    if len_usize > MAX_FRAME_BYTES {
        return ChunkReadOutcome::Err(UpstreamError::Protocol(
            "mesh relay body chunk exceeded limit".to_owned(),
        ));
    }
    let mut data = vec![0u8; len_usize];
    match recv.read_exact(&mut data).await {
        Ok(()) => ChunkReadOutcome::Data(Bytes::from(data)),
        Err(err) => ChunkReadOutcome::Err(UpstreamError::Protocol(err.to_string())),
    }
}

async fn write_stream_body(send: &mut SendStream, mut body: BoxBody) -> Result<(), UpstreamError> {
    while let Some(frame_res) = body.frame().await {
        let Ok(frame) = frame_res else {
            let _ = send.write_all(&BODY_ERR_SENTINEL.to_be_bytes()).await;
            return Err(UpstreamError::Protocol(
                "body error while writing mesh stream".to_owned(),
            ));
        };
        if let Some(data) = frame.into_data().ok().filter(|d| !d.is_empty()) {
            for chunk in data.chunks(MAX_FRAME_BYTES) {
                let len_u32 = u32::try_from(chunk.len()).unwrap_or(u32::MAX - 1);
                send.write_all(&len_u32.to_be_bytes())
                    .await
                    .map_err(io_to_proto)?;
                send.write_all(chunk).await.map_err(io_to_proto)?;
            }
        }
    }
    send.write_all(&BODY_EOF_SENTINEL.to_be_bytes())
        .await
        .map_err(io_to_proto)?;
    Ok(())
}

async fn pump_chunk_frames(recv: &mut RecvStream, send: &mut SendStream) -> Result<(), ()> {
    loop {
        let mut len_buf = [0u8; 4];
        if recv.read_exact(&mut len_buf).await.is_err() {
            return Err(());
        }
        let len = u32::from_be_bytes(len_buf);
        if send.write_all(&len_buf).await.is_err() {
            return Err(());
        }
        if len == BODY_EOF_SENTINEL || len == BODY_ERR_SENTINEL {
            return Ok(());
        }
        let len_usize = usize::try_from(len).unwrap_or(usize::MAX);
        if len_usize > MAX_FRAME_BYTES {
            return Err(());
        }
        let mut buf = vec![0u8; len_usize];
        if recv.read_exact(&mut buf).await.is_err() {
            return Err(());
        }
        if send.write_all(&buf).await.is_err() {
            return Err(());
        }
    }
}

async fn forward_l7_response_stream(
    next_recv: &mut RecvStream,
    client_send: &mut SendStream,
) -> Result<(), ()> {
    let resp_hdr = read_postcard_frame::<L7RelayResponseHeaderV1>(next_recv, MAX_HEADER_BYTES)
        .await
        .map_err(|_| ())?;
    write_postcard_frame(client_send, &resp_hdr)
        .await
        .map_err(|_| ())?;
    pump_chunk_frames(next_recv, client_send).await
}

fn extract_l7_header(
    req: &Request<BoxBody>,
    pool_id: &UpstreamPoolId,
    host: &str,
    force_h1: bool,
) -> L7RelayRequestHeaderV1 {
    let headers = req
        .headers()
        .iter()
        .filter(|(k, _)| {
            let n = k.as_str();
            !n.starts_with("x-nozdormu-mesh-")
                && !matches!(
                    n,
                    "connection" | "keep-alive" | "transfer-encoding" | "upgrade" | "te"
                )
        })
        .map(|(k, v)| (k.as_str().to_owned(), v.as_bytes().to_vec()))
        .collect();
    L7RelayRequestHeaderV1 {
        pool_id: pool_id.as_str().to_owned(),
        host: host.to_owned(),
        method: req.method().as_str().to_owned(),
        uri: req
            .uri()
            .path_and_query()
            .map_or("/", http::uri::PathAndQuery::as_str)
            .to_owned(),
        headers,
        remaining_hops: Vec::new(),
        hop_budget: HARD_MAX_RELAY_HOPS + 1,
        visited: Vec::new(),
        force_h1,
    }
}

async fn write_postcard_frame<T: Serialize>(
    send: &mut SendStream,
    value: &T,
) -> Result<(), UpstreamError> {
    let encoded = postcard::to_allocvec(value)
        .map_err(|e| UpstreamError::Protocol(format!("mesh encode failed: {e}")))?;
    let len_u32 = u32::try_from(encoded.len())
        .map_err(|_| UpstreamError::Protocol("mesh frame exceeds u32".to_owned()))?;
    send.write_all(&len_u32.to_be_bytes())
        .await
        .map_err(io_to_proto)?;
    send.write_all(&encoded).await.map_err(io_to_proto)?;
    Ok(())
}

async fn read_postcard_frame<T: for<'de> Deserialize<'de>>(
    recv: &mut RecvStream,
    max_len: usize,
) -> Result<T, UpstreamError> {
    let mut len_buf = [0u8; 4];
    recv.read_exact(&mut len_buf)
        .await
        .map_err(|e| UpstreamError::Protocol(format!("mesh frame len read failed: {e}")))?;
    let len = usize::try_from(u32::from_be_bytes(len_buf)).unwrap_or(usize::MAX);
    if len == 0 || len > max_len {
        return Err(UpstreamError::Protocol(format!(
            "mesh frame length {len} out of bounds"
        )));
    }
    let mut buf = vec![0u8; len];
    recv.read_exact(&mut buf)
        .await
        .map_err(|e| UpstreamError::Protocol(format!("mesh frame read failed: {e}")))?;
    postcard::from_bytes(&buf)
        .map_err(|e| UpstreamError::Protocol(format!("mesh frame decode failed: {e}")))
}

async fn send_l7_error(send: &mut SendStream, status: StatusCode) -> Result<(), UpstreamError> {
    let hdr = L7RelayResponseHeaderV1 {
        status: status.as_u16(),
        headers: vec![("content-type".to_owned(), b"text/plain".to_vec())],
    };
    write_postcard_frame(send, &hdr).await?;
    send.write_all(&BODY_EOF_SENTINEL.to_be_bytes())
        .await
        .map_err(io_to_proto)?;
    let _ = send.finish();
    Ok(())
}

async fn write_l4_tcp_err(send: &mut SendStream, msg: &str) -> Result<(), UpstreamError> {
    write_postcard_frame(
        send,
        &L4TcpRelayAckV1 {
            ok: false,
            selected_addr: String::new(),
            error: msg.to_owned(),
        },
    )
    .await?;
    let _ = send.finish();
    Ok(())
}

fn io_to_proto<E: std::fmt::Display>(err: E) -> UpstreamError {
    UpstreamError::Protocol(err.to_string())
}

fn build_relay_transport_config(
    telemetry: Option<Arc<ProbTelemetryCollector>>,
) -> Arc<TransportConfig> {
    let mut transport = TransportConfig::default();
    transport.congestion_controller_factory(build_controller_factory_with_telemetry(
        H3TransportOptions {
            congestion: H3CongestionAlgo::Prob,
            max_window_bytes: DEFAULT_H3_MAX_WINDOW_BYTES,
        },
        telemetry,
    ));
    transport.datagram_receive_buffer_size(Some(DEFAULT_DATAGRAM_BUF_BYTES));
    transport.datagram_send_buffer_size(DEFAULT_DATAGRAM_BUF_BYTES);
    transport.max_concurrent_bidi_streams(VarInt::from_u32(4_096));
    transport.keep_alive_interval(Some(Duration::from_secs(5)));
    transport.max_idle_timeout(Some(VarInt::from_u32(30_000).into()));
    Arc::new(transport)
}

fn parse_certs_and_key(
    tls: &MeshRelayTlsConfig,
) -> Result<
    (
        RootCertStore,
        Vec<CertificateDer<'static>>,
        PrivateKeyDer<'static>,
    ),
    MeshError,
> {
    let mut roots = RootCertStore::empty();
    let ca_certs: Vec<CertificateDer<'static>> =
        CertificateDer::pem_slice_iter(tls.ca_pem.as_bytes())
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| MeshError::Config(format!("invalid mesh CA PEM: {e}")))?;
    if ca_certs.is_empty() {
        return Err(MeshError::Config(
            "mesh CA PEM contained no certs".to_owned(),
        ));
    }
    for cert in ca_certs {
        roots
            .add(cert)
            .map_err(|e| MeshError::Config(format!("failed to add mesh CA cert: {e}")))?;
    }
    let chain: Vec<CertificateDer<'static>> =
        CertificateDer::pem_slice_iter(tls.cert_pem.as_bytes())
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| MeshError::Config(format!("invalid mesh node cert PEM: {e}")))?;
    if chain.is_empty() {
        return Err(MeshError::Config(
            "mesh node cert PEM contained no certs".to_owned(),
        ));
    }
    let key = PrivateKeyDer::from_pem_slice(tls.key_pem.as_bytes())
        .map_err(|e| MeshError::Config(format!("invalid mesh node key PEM: {e}")))?;
    Ok((roots, chain, key))
}

fn build_quic_server_config(tls: &MeshRelayTlsConfig) -> Result<ServerConfig, MeshError> {
    let (roots, chain, key) = parse_certs_and_key(tls)?;
    let provider = nozdormu_proto::tls::provider_for_pqc_strict(tls.pqc_strict);
    let verifier =
        WebPkiClientVerifier::builder_with_provider(Arc::new(roots), Arc::clone(&provider))
            .build()
            .map_err(|e| MeshError::Config(format!("mesh client verifier failed: {e}")))?;
    let mut server_tls = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| MeshError::Config(e.to_string()))?
        .with_client_cert_verifier(verifier)
        .with_single_cert(chain, key)
        .map_err(|e| MeshError::Config(format!("mesh server cert/key error: {e}")))?;
    server_tls.alpn_protocols = vec![MESH_ALPN.to_vec()];
    let quic_crypto = QuicServerConfig::try_from(server_tls)
        .map_err(|e| MeshError::Config(format!("mesh QuicServerConfig error: {e}")))?;
    let mut cfg = ServerConfig::with_crypto(Arc::new(quic_crypto));
    cfg.transport_config(build_relay_transport_config(None));
    Ok(cfg)
}

fn build_quic_client_config(tls: &MeshRelayTlsConfig) -> Result<ClientConfig, MeshError> {
    let (roots, chain, key) = parse_certs_and_key(tls)?;
    let provider = nozdormu_proto::tls::provider_for_pqc_strict(tls.pqc_strict);
    let mut client_tls = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| MeshError::Config(e.to_string()))?
        .with_root_certificates(roots)
        .with_client_auth_cert(chain, key)
        .map_err(|e| MeshError::Config(format!("mesh client cert/key error: {e}")))?;
    client_tls.alpn_protocols = vec![MESH_ALPN.to_vec()];
    let quic_crypto = QuicClientConfig::try_from(client_tls)
        .map_err(|e| MeshError::Config(format!("mesh QuicClientConfig error: {e}")))?;
    let mut cfg = ClientConfig::new(Arc::new(quic_crypto));
    cfg.transport_config(build_relay_transport_config(None));
    Ok(cfg)
}

/// Ensures `empty_body` stays linked cleanly without unused warnings in minimal builds.
#[allow(dead_code)]
fn _unused_empty_body() -> BoxBody {
    empty_body()
}
