//! `hyper` + `tokio-rustls` (`aws-lc-rs`) server exposing node enrollment, HTTP-01 fallback,
//! and the bidirectional mTLS HTTP/2 `WatchHub` stream.

use std::convert::Infallible;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use bytes::{Bytes, BytesMut};
use http::header::CONTENT_TYPE;
use http::{Method, Request, Response, StatusCode};
use http_body_util::{BodyExt as _, Full};
use hyper::body::{Body, Frame, Incoming};
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto;
use nozdormu_ctrl_pki::{ClusterCa, PkiError, verify_edge_peer_san};
use nozdormu_ctrl_store::StoreError;
use nozdormu_proto::tls::cluster_mtls_provider;
use nozdormu_proto::{
    CtrlToDnsFrame, CtrlToEdgeFrame, DEFAULT_MAX_FRAME_BYTES, DnsToCtrlFrame, EdgeToCtrlFrame,
    EnrollRequest, NodeCsr, NodeRole, encode_frame, try_decode_frame,
};
use rustls::ServerConfig;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, watch};
use tokio::task::JoinHandle;
use tokio_rustls::TlsAcceptor;
use tracing::{debug, warn};

use crate::config::{HubServerConfig, HubTlsIdentity};
use crate::error::HubError;
use crate::hub::{RevisionWatcherHandle, WatchHub};

type BoxBody = http_body_util::combinators::BoxBody<Bytes, Infallible>;

/// Running [`HubServer`] handle exposing bound listener addresses and graceful shutdown.
#[derive(Debug)]
pub struct HubServerHandle {
    tls: HubTls,
    enroll_addr: SocketAddr,
    mtls_addr: SocketAddr,
    http01_addr: Option<SocketAddr>,
    shutdown_tx: watch::Sender<bool>,
    tasks: Vec<JoinHandle<()>>,
    watcher: Option<RevisionWatcherHandle>,
    dns_watcher: Option<RevisionWatcherHandle>,
}

impl HubServerHandle {
    #[doc = "Access the running listener pair for credential updates."]
    #[must_use]
    pub fn tls(&self) -> HubTls {
        self.tls.clone()
    }

    /// Returns the bound address of the server-TLS enrollment and HTTP-01 listener.
    #[must_use]
    pub const fn enroll_addr(&self) -> SocketAddr {
        self.enroll_addr
    }

    /// Returns the bound address of the mTLS HTTP/2 `WatchHub` stream listener.
    #[must_use]
    pub const fn mtls_addr(&self) -> SocketAddr {
        self.mtls_addr
    }

    /// Returns the bound address of the optional plaintext HTTP-01 fallback listener.
    #[must_use]
    pub const fn http01_addr(&self) -> Option<SocketAddr> {
        self.http01_addr
    }

    /// Signals all server listeners and background watchers to stop and awaits their completion.
    pub async fn shutdown(mut self) {
        let _ = self.shutdown_tx.send(true);
        if let Some(watcher) = self.watcher.take() {
            watcher.shutdown().await;
        }
        if let Some(dns_watcher) = self.dns_watcher.take() {
            dns_watcher.shutdown().await;
        }
        for task in self.tasks.drain(..) {
            let _ = task.await;
        }
    }
}

impl Drop for HubServerHandle {
    fn drop(&mut self) {
        let _ = self.shutdown_tx.send(true);
    }
}

/// Network server hosting [`WatchHub`] endpoints over `hyper` and `tokio-rustls` (`aws-lc-rs`).
#[derive(Debug, Clone)]
pub struct HubServer {
    hub: WatchHub,
    config: HubServerConfig,
}

impl HubServer {
    /// Creates a new [`HubServer`] serving `hub` with `config`.
    #[must_use]
    pub fn new(hub: WatchHub, config: HubServerConfig) -> Self {
        Self { hub, config }
    }

    /// Binds all configured listeners, spawns the [`WatchHub`] revision watcher if not already
    /// started, and begins accepting connections.
    ///
    /// # Errors
    ///
    /// Returns [`HubError`] if TLS configuration or TCP binding fails.
    pub async fn serve(self) -> Result<HubServerHandle, HubError> {
        let provider = self
            .config
            .provider
            .clone()
            .unwrap_or_else(cluster_mtls_provider);

        let initial = Listeners::new(
            &self.hub.cluster_ca(),
            &self.config.tls_identity,
            self.config
                .mtls_tls_identity
                .as_ref()
                .unwrap_or(&self.config.tls_identity),
            provider.clone(),
        )?;
        let (live, listeners) = watch::channel(initial);
        let tls = HubTls {
            live,
            authority: self.hub.cluster_ca.clone(),
            provider,
        };
        let enroll_listener = TcpListener::bind(self.config.enroll_addr).await?;
        let enroll_addr = enroll_listener.local_addr()?;

        let mtls_listener = TcpListener::bind(self.config.mtls_addr).await?;
        let mtls_addr = mtls_listener.local_addr()?;

        let http01_listener = match self.config.http01_addr {
            Some(addr) => Some(TcpListener::bind(addr).await?),
            None => None,
        };
        let http01_addr = match &http01_listener {
            Some(listener) => Some(listener.local_addr()?),
            None => None,
        };

        let watcher = self.hub.spawn_revision_watcher();
        let dns_watcher = self.hub.spawn_dns_revision_watcher();
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let mut tasks = Vec::with_capacity(3);

        tasks.push(spawn_enroll_loop(
            self.hub.clone(),
            enroll_listener,
            listeners.clone(),
            shutdown_rx.clone(),
        ));
        tasks.push(spawn_mtls_loop(
            self.hub.clone(),
            mtls_listener,
            listeners,
            shutdown_rx.clone(),
        ));
        if let Some(listener) = http01_listener {
            tasks.push(spawn_http01_loop(self.hub, listener, shutdown_rx));
        }

        Ok(HubServerHandle {
            tls,
            enroll_addr,
            mtls_addr,
            http01_addr,
            shutdown_tx,
            tasks,
            watcher,
            dns_watcher,
        })
    }
}

#[derive(Debug)]
struct Listeners {
    enrollment: Arc<ServerConfig>,
    stream: Arc<ServerConfig>,
}

impl Listeners {
    fn new(
        ca: &ClusterCa,
        enrollment: &HubTlsIdentity,
        stream: &HubTlsIdentity,
        provider: Arc<rustls::crypto::CryptoProvider>,
    ) -> Result<Self, HubError> {
        Ok(Self {
            enrollment: build_server_tls_config(
                enrollment,
                provider.clone(),
                None,
                vec![b"h2".to_vec(), b"http/1.1".to_vec()],
            )?,
            stream: build_server_tls_config(
                stream,
                provider,
                Some(ca.client_cert_verifier()?),
                vec![b"h2".to_vec()],
            )?,
        })
    }
}

#[doc = "Live enrollment and WatchHub TLS settings for new connections."]
#[derive(Clone, Debug)]
pub struct HubTls {
    live: watch::Sender<Listeners>,
    authority: watch::Sender<Arc<ClusterCa>>,
    provider: Arc<rustls::crypto::CryptoProvider>,
}

impl HubTls {
    #[doc = "Publish a verified listener pair, client verifier and active signer together."]
    #[doc = "# Errors"]
    #[doc = "Rejects any invalid credential or trust bundle before publication."]
    pub fn reload(
        &self,
        ca: Arc<ClusterCa>,
        enrollment: &HubTlsIdentity,
        stream: &HubTlsIdentity,
    ) -> Result<(), HubError> {
        let next = Listeners::new(&ca, enrollment, stream, self.provider.clone())?;
        self.authority.send_modify(|current| {
            self.live.send_replace(next);
            *current = ca;
        });
        Ok(())
    }
}

fn build_server_tls_config(
    identity: &HubTlsIdentity,
    provider: Arc<rustls::crypto::CryptoProvider>,
    client_verifier: Option<Arc<dyn rustls::server::danger::ClientCertVerifier>>,
    alpn_protocols: Vec<Vec<u8>>,
) -> Result<Arc<ServerConfig>, HubError> {
    let key = identity.certified_key(&provider)?;
    let builder = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| HubError::Tls(format!("TLS 1.3 protocol version setup failed: {e}")))?;
    let builder = match client_verifier {
        Some(verifier) => builder.with_client_cert_verifier(verifier),
        None => builder.with_no_client_auth(),
    };
    let mut cfg = builder.with_cert_resolver(Arc::new(rustls::sign::SingleCertAndKey::from(key)));
    cfg.alpn_protocols = alpn_protocols;
    Ok(Arc::new(cfg))
}

fn spawn_enroll_loop(
    hub: WatchHub,
    listener: TcpListener,
    listeners: watch::Receiver<Listeners>,
    mut shutdown: watch::Receiver<bool>,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        loop {
            tokio::select! {
                biased;
                changed = shutdown.changed() => {
                    if changed.is_err() || *shutdown.borrow() {
                        break;
                    }
                }
                accepted = listener.accept() => {
                    match accepted {
                        Ok((stream, _peer)) => {
                            let hub = hub.clone();
                            let acceptor = TlsAcceptor::from(listeners.borrow().enrollment.clone());
                            tokio::spawn(async move {
                                match acceptor.accept(stream).await {
                                    Ok(tls_stream) => {
                                        let io = TokioIo::new(tls_stream);
                                        let svc = service_fn(move |req| {
                                            let hub = hub.clone();
                                            async move { Ok::<_, Infallible>(handle_enroll_or_challenge(hub, req).await) }
                                        });
                                        if let Err(err) = auto::Builder::new(TokioExecutor::new())
                                            .serve_connection(io, svc)
                                            .await
                                        {
                                            debug!(error = %err, "enrollment TLS HTTP connection closed");
                                        }
                                    }
                                    Err(err) => {
                                        debug!(error = %err, "enrollment TLS handshake failed");
                                    }
                                }
                            });
                        }
                        Err(err) => {
                            warn!(error = %err, "enrollment TCP accept error");
                        }
                    }
                }
            }
        }
    })
}

fn spawn_http01_loop(
    hub: WatchHub,
    listener: TcpListener,
    mut shutdown: watch::Receiver<bool>,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        loop {
            tokio::select! {
                biased;
                changed = shutdown.changed() => {
                    if changed.is_err() || *shutdown.borrow() {
                        break;
                    }
                }
                accepted = listener.accept() => {
                    match accepted {
                        Ok((stream, _peer)) => {
                            let hub = hub.clone();
                            tokio::spawn(async move {
                                let io = TokioIo::new(stream);
                                let svc = service_fn(move |req| {
                                    let hub = hub.clone();
                                    async move { Ok::<_, Infallible>(handle_http01_only(hub, req).await) }
                                });
                                if let Err(err) = auto::Builder::new(TokioExecutor::new())
                                    .serve_connection(io, svc)
                                    .await
                                {
                                    debug!(error = %err, "HTTP-01 fallback connection closed");
                                }
                            });
                        }
                        Err(err) => {
                            warn!(error = %err, "HTTP-01 fallback TCP accept error");
                        }
                    }
                }
            }
        }
    })
}

fn spawn_mtls_loop(
    hub: WatchHub,
    listener: TcpListener,
    listeners: watch::Receiver<Listeners>,
    mut shutdown: watch::Receiver<bool>,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        loop {
            tokio::select! {
                biased;
                changed = shutdown.changed() => {
                    if changed.is_err() || *shutdown.borrow() {
                        break;
                    }
                }
                accepted = listener.accept() => {
                    match accepted {
                        Ok((stream, peer_addr)) => {
                            let hub = hub.clone();
                            let acceptor = TlsAcceptor::from(listeners.borrow().stream.clone());
                            tokio::spawn(async move {
                                serve_mtls_connection(hub, acceptor, stream, peer_addr).await;
                            });
                        }
                        Err(err) => {
                            warn!(error = %err, "mTLS WatchHub TCP accept error");
                        }
                    }
                }
            }
        }
    })
}

async fn serve_mtls_connection(
    hub: WatchHub,
    acceptor: TlsAcceptor,
    stream: TcpStream,
    peer_addr: SocketAddr,
) {
    let tls_stream = match acceptor.accept(stream).await {
        Ok(s) => s,
        Err(err) => {
            debug!(%peer_addr, error = %err, "mTLS handshake failed");
            return;
        }
    };
    let Some(leaf_der) = tls_stream
        .get_ref()
        .1
        .peer_certificates()
        .and_then(|certs| certs.first())
    else {
        warn!(%peer_addr, "mTLS connection lacked peer leaf certificate");
        return;
    };
    let peer_node_id = match verify_edge_peer_san(leaf_der.as_ref()) {
        Ok(id) => id,
        Err(err) => {
            warn!(%peer_addr, error = %err, "mTLS peer certificate SAN validation failed");
            return;
        }
    };

    let Ok(info) = zilliax::CertificateInfo::from_der(leaf_der.as_ref()) else {
        return;
    };
    let valid_ms = u64::try_from(info.not_after)
        .unwrap_or_default()
        .saturating_mul(1000)
        .saturating_sub(nozdormu_ctrl_store::now_unix_ms());
    let peer = Peer {
        node: peer_node_id,
        fingerprint: info.fingerprint,
    };
    let io = TokioIo::new(tls_stream);
    let svc = service_fn(move |req| {
        let hub = hub.clone();
        let peer = peer.clone();
        async move { Ok::<_, Infallible>(handle_mtls_stream_request(hub, peer, req).await) }
    });
    let connection =
        hyper::server::conn::http2::Builder::new(TokioExecutor::new()).serve_connection(io, svc);
    if let Ok(Err(err)) =
        tokio::time::timeout(std::time::Duration::from_millis(valid_ms), connection).await
    {
        debug!(%peer_addr, error = %err, "mTLS WatchHub H2 connection closed");
    }
}

async fn handle_enroll_or_challenge(hub: WatchHub, req: Request<Incoming>) -> Response<BoxBody> {
    if req.uri().path() == EnrollRequest::PATH {
        return match *req.method() {
            Method::GET => policy(&hub),
            Method::POST => issue(&hub, req, None).await,
            _ => text_response(StatusCode::METHOD_NOT_ALLOWED, "expected GET or POST"),
        };
    }
    handle_http01_only(hub, req).await
}

async fn handle_http01_only(hub: WatchHub, req: Request<Incoming>) -> Response<BoxBody> {
    let host = req
        .uri()
        .authority()
        .map(|a| a.host().to_owned())
        .or_else(|| {
            let authority = req
                .headers()
                .get(http::header::HOST)?
                .to_str()
                .ok()?
                .parse::<http::uri::Authority>()
                .ok()?;
            Some(authority.host().to_owned())
        });
    if req.method() == Method::GET
        && let Some(host) = host
        && let Some(token) = req
            .uri()
            .path()
            .strip_prefix("/.well-known/acme-challenge/")
        && !token.is_empty()
        && !token.contains('/')
        && let Some(key_auth) = hub.lookup_http01_challenge(&host, token).await
    {
        return text_response(StatusCode::OK, key_auth);
    }
    text_response(StatusCode::NOT_FOUND, "challenge token not found")
}

fn policy(hub: &WatchHub) -> Response<BoxBody> {
    match serde_json::to_vec(&hub.cluster_ca().node_algorithm()) {
        Ok(json) => json_response(StatusCode::OK, json),
        Err(err) => text_response(StatusCode::INTERNAL_SERVER_ERROR, err.to_string()),
    }
}

async fn issue(hub: &WatchHub, req: Request<Incoming>, peer: Option<&Peer>) -> Response<BoxBody> {
    let mesh = req.uri().path() == NodeCsr::MESH_PATH;
    let body = match read_bounded_body(req.into_body(), hub.config().max_enroll_body_bytes).await {
        Ok(bytes) => bytes,
        Err(status) => return text_response(status, "request body too large or unreadable"),
    };
    let signed = match peer {
        None => {
            let Ok(enrollment) = serde_json::from_slice::<EnrollRequest>(&body) else {
                return text_response(StatusCode::BAD_REQUEST, "invalid enrollment request");
            };
            hub.handle_enroll(enrollment).await
        }
        Some(peer) => {
            let Ok(request) = serde_json::from_slice::<NodeCsr>(&body) else {
                return text_response(StatusCode::BAD_REQUEST, "invalid signing request");
            };
            let ca = hub.cluster_ca();
            if mesh {
                ca.issue_mesh_peer(&peer.node, &peer.fingerprint, request)
                    .await
            } else {
                ca.rotate_node(&peer.node, &peer.fingerprint, request).await
            }
            .map_err(HubError::from)
        }
    };
    match signed {
        Ok(response) => match serde_json::to_vec(&response) {
            Ok(json) => json_response(StatusCode::OK, json),
            Err(e) => text_response(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
        },
        Err(HubError::Pki(
            PkiError::InvalidNodeId(_)
            | PkiError::Store(StoreError::InvalidInput(_))
            | PkiError::Certificate(zilliax::Error::Policy(_) | zilliax::Error::Invalid(_)),
        )) => text_response(StatusCode::BAD_REQUEST, "invalid node identity or CSR"),
        Err(HubError::Pki(PkiError::Store(
            StoreError::InvalidJoinToken
            | StoreError::JoinTokenAlreadyUsed
            | StoreError::JoinTokenExpired
            | StoreError::JoinTokenNodeMismatch { .. },
        ))) => text_response(StatusCode::UNAUTHORIZED, "enrollment rejected"),
        Err(HubError::Pki(PkiError::Store(StoreError::Conflict))) => {
            text_response(StatusCode::CONFLICT, "stale node credential")
        }
        Err(err) => {
            warn!(error=%err,"agent certificate issuance failed");
            text_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                "certificate issuance unavailable",
            )
        }
    }
}

#[derive(Clone)]
struct Peer {
    node: nozdormu_proto::NodeId,
    fingerprint: String,
}

impl Peer {
    async fn authorize(
        &self,
        hub: &WatchHub,
        role: NodeRole,
        confirm: bool,
    ) -> Result<(), HubError> {
        hub.store()
            .update_node(
                &self.node,
                nozdormu_ctrl_store::NodeUpdate::Authorize {
                    role,
                    fingerprint: self.fingerprint.clone(),
                    confirm,
                },
            )
            .await?;
        Ok(())
    }
}

async fn handle_mtls_stream_request(
    hub: WatchHub,
    peer: Peer,
    req: Request<Incoming>,
) -> Response<BoxBody> {
    if matches!(req.uri().path(), NodeCsr::ROTATE_PATH | NodeCsr::MESH_PATH) {
        return match *req.method() {
            Method::GET => policy(&hub),
            Method::POST => issue(&hub, req, Some(&peer)).await,
            _ => text_response(StatusCode::METHOD_NOT_ALLOWED, "expected GET or POST"),
        };
    }
    if req.method() != Method::POST {
        return text_response(StatusCode::NOT_FOUND, "not found");
    }
    if req
        .headers()
        .get(CONTENT_TYPE)
        .is_none_or(|v| v != nozdormu_proto::framing::WATCH_CONTENT_TYPE)
    {
        return text_response(
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            nozdormu_proto::framing::WATCH_CONTENT_TYPE,
        );
    }
    let role = match req.uri().path() {
        "/hub/v1/stream" => NodeRole::Edge,
        "/hub/v1/dns-stream" => NodeRole::Dns,
        _ => return text_response(StatusCode::NOT_FOUND, "not found"),
    };
    match peer.authorize(&hub, role, false).await {
        Ok(()) => {}
        Err(HubError::Store(StoreError::Conflict)) => {
            return text_response(
                StatusCode::FORBIDDEN,
                "unauthorized node certificate or role",
            );
        }
        Err(_) => {
            return text_response(StatusCode::SERVICE_UNAVAILABLE, "node registry unavailable");
        }
    }
    let capacity = hub.config().outbound_channel_capacity.max(1);
    let (tx, response) = match role {
        NodeRole::Edge => {
            let (tx, resp) = outbound(capacity);
            (Stream::Edge(tx), resp)
        }
        NodeRole::Dns => {
            let (tx, resp) = outbound(capacity);
            (Stream::Dns(tx), resp)
        }
    };
    let id = hub.allocate_session_id();
    tokio::spawn(async move {
        if let Err(error) = tx.consume(&peer, &hub, id, req.into_body()).await {
            debug!(node=%peer.node,%error,"WatchHub input closed");
        }
        match role {
            NodeRole::Edge => hub.unregister_session(&peer.node, id).await,
            NodeRole::Dns => hub.unregister_dns_session(&peer.node, id).await,
        }
    });
    response
}

enum Stream {
    Edge(mpsc::Sender<CtrlToEdgeFrame>),
    Dns(mpsc::Sender<CtrlToDnsFrame>),
}

impl Stream {
    async fn watch_authorization(
        &self,
        peer: &Peer,
        hub: &WatchHub,
        session_id: u64,
    ) -> Result<(), HubError> {
        use std::time::Duration;
        let mut updates = hub.store().subscribe_node_changes();
        let mut requested = false;
        loop {
            let status = hub
                .store()
                .get_node(&peer.node)
                .await?
                .ok_or_else(|| HubError::InvalidNode(peer.node.clone()))?;
            let expiry = u64::try_from(status.cert_not_after_unix.unwrap_or_default())
                .unwrap_or_default()
                .saturating_mul(1000);
            let remaining = expiry.saturating_sub(nozdormu_ctrl_store::now_unix_ms());
            if status.certificate_revoked
                || remaining == 0
                || status.certificate_fingerprint.as_deref() != Some(peer.fingerprint.as_str())
                || !hub
                    .current_session(&peer.node, status.role, session_id)
                    .await
            {
                return Err(HubError::InvalidNode(peer.node.clone()));
            }
            if status.renewal_requested && !requested {
                match self {
                    Self::Edge(tx) => tx
                        .send(CtrlToEdgeFrame::RenewNodeCert)
                        .await
                        .map_err(|_| HubError::ChannelClosed)?,
                    Self::Dns(tx) => tx
                        .send(CtrlToDnsFrame::RenewNodeCert)
                        .await
                        .map_err(|_| HubError::ChannelClosed)?,
                }
                requested = true;
            }
            let poll = tokio::time::sleep(Duration::from_millis(remaining.min(30_000)));
            tokio::pin!(poll);
            loop {
                tokio::select! {
                    () = &mut poll => break,
                    event = updates.recv() => match event {
                        Ok(node) if node != peer.node => {}
                        Err(tokio::sync::broadcast::error::RecvError::Closed) => return Err(HubError::ChannelClosed),
                        _ => break,
                    }
                }
            }
        }
    }

    async fn consume(
        &self,
        peer: &Peer,
        hub: &WatchHub,
        session_id: u64,
        mut body: Incoming,
    ) -> Result<(), HubError> {
        let mut buf = BytesMut::with_capacity(4096);
        let mut registered = false;
        let authorization = self.watch_authorization(peer, hub, session_id);
        tokio::pin!(authorization);
        loop {
            let frame = tokio::select! {
                biased;
                result = &mut authorization, if registered => return result,
                frame = body.frame() => frame,
            };
            let Some(frame) = frame else { break };
            let Ok(data) = frame.map_err(|_| HubError::ChannelClosed)?.into_data() else {
                continue;
            };
            if buf.len().saturating_add(data.len()) > DEFAULT_MAX_FRAME_BYTES * 2 {
                return Err(HubError::ChannelClosed);
            }
            buf.extend_from_slice(&data);
            loop {
                match self {
                    Self::Edge(tx) => {
                        let Some(frame) =
                            try_decode_frame::<EdgeToCtrlFrame>(&mut buf, DEFAULT_MAX_FRAME_BYTES)?
                        else {
                            break;
                        };
                        let hello = match &frame {
                            EdgeToCtrlFrame::Hello { node_id, .. } => Some(node_id),
                            _ => None,
                        };
                        peer.check_frame(hub, session_id, NodeRole::Edge, registered, hello)
                            .await?;
                        hub.handle_authenticated_frame(&peer.node, session_id, tx, frame)
                            .await?;
                    }
                    Self::Dns(tx) => {
                        let Some(frame) =
                            try_decode_frame::<DnsToCtrlFrame>(&mut buf, DEFAULT_MAX_FRAME_BYTES)?
                        else {
                            break;
                        };
                        let hello = match &frame {
                            DnsToCtrlFrame::Hello { node_id, .. } => Some(node_id),
                            _ => None,
                        };
                        peer.check_frame(hub, session_id, NodeRole::Dns, registered, hello)
                            .await?;
                        hub.handle_authenticated_dns_frame(&peer.node, session_id, tx, frame)
                            .await?;
                    }
                }
                registered = true;
            }
        }
        Ok(())
    }
}

impl Peer {
    async fn check_frame(
        &self,
        hub: &WatchHub,
        session_id: u64,
        role: NodeRole,
        registered: bool,
        hello: Option<&nozdormu_proto::NodeId>,
    ) -> Result<(), HubError> {
        match (registered, hello) {
            (false, Some(node)) if node == &self.node => self.authorize(hub, role, true).await,
            (true, None) if hub.current_session(&self.node, role, session_id).await => Ok(()),
            _ => Err(HubError::InvalidNode(self.node.clone())),
        }
    }
}

fn outbound<T: serde::Serialize + Send + 'static>(
    capacity: usize,
) -> (mpsc::Sender<T>, Response<BoxBody>) {
    let (tx, rx) = mpsc::channel(capacity);
    let mut response = Response::new(OutboundFrameBody { rx }.boxed());
    response.headers_mut().insert(
        CONTENT_TYPE,
        http::HeaderValue::from_static(nozdormu_proto::framing::WATCH_CONTENT_TYPE),
    );
    (tx, response)
}

struct OutboundFrameBody<T> {
    rx: mpsc::Receiver<T>,
}

impl<T: serde::Serialize> Body for OutboundFrameBody<T> {
    type Data = Bytes;
    type Error = Infallible;
    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        self.rx.poll_recv(cx).map(|next| {
            next.and_then(|frame| match encode_frame(&frame) {
                Ok(encoded) => Some(Ok(Frame::data(Bytes::from(encoded)))),
                Err(error) => {
                    warn!(%error,"failed to encode WatchHub frame");
                    None
                }
            })
        })
    }
}

async fn read_bounded_body(mut body: Incoming, max_bytes: usize) -> Result<Vec<u8>, StatusCode> {
    let mut out = Vec::new();
    while let Some(frame) = body.frame().await {
        let frame = frame.map_err(|_| StatusCode::BAD_REQUEST)?;
        if let Ok(data) = frame.into_data() {
            if out.len().saturating_add(data.len()) > max_bytes {
                return Err(StatusCode::PAYLOAD_TOO_LARGE);
            }
            out.extend_from_slice(&data);
        }
    }
    Ok(out)
}

fn text_response(status: StatusCode, msg: impl Into<Bytes>) -> Response<BoxBody> {
    let mut resp = Response::new(Full::new(msg.into()).boxed());
    *resp.status_mut() = status;
    resp.headers_mut().insert(
        CONTENT_TYPE,
        http::HeaderValue::from_static("text/plain; charset=utf-8"),
    );
    resp
}

fn json_response(status: StatusCode, json: Vec<u8>) -> Response<BoxBody> {
    let mut resp = Response::new(Full::new(Bytes::from(json)).boxed());
    *resp.status_mut() = status;
    resp.headers_mut().insert(
        CONTENT_TYPE,
        http::HeaderValue::from_static("application/json"),
    );
    resp
}
