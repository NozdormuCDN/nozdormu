//! HTTP/3 (QUIC + `windlord-quinn` `SSCP-PROB`) multiplexed upstream client pool with fast
//! UDP blackhole failback support for `UpstreamProtocol::H3` and `UpstreamProtocol::AutoH3`.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::{Buf as _, Bytes};
use http::{Request, Response};
use http_body_util::BodyExt as _;
use hyper::body::{Body, Frame};
use nozdormu_proto::EdgeOriginMtls;
use quinn::crypto::rustls::QuicClientConfig;
use quinn::{ClientConfig, Endpoint, EndpointConfig, TokioRuntime, TransportConfig, VarInt};
use rustls::RootCertStore;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject as _};
use tokio::sync::Mutex as AsyncMutex;
use windlord::quinn::{
    H3CongestionAlgo, H3TransportOptions, MAX_H3_MAX_WINDOW_BYTES, ProbTelemetryCollector,
    build_controller_factory_with_telemetry,
};
use zeroize::Zeroizing;

use crate::body::BoxBody;
use crate::error::UpstreamError;
use crate::pool::EndpointState;
use crate::tuning::tune_udp_socket_buffers;

/// Default handshake timeout (`500 ms`) for `AutoH3` UDP blackhole probing.
pub const DEFAULT_AUTO_H3_PROBE_TIMEOUT: Duration = Duration::from_millis(500);
/// Default negative-cache cooldown (`60 s`) after an `AutoH3` UDP blackhole failure.
pub const DEFAULT_AUTO_H3_COOLDOWN: Duration = Duration::from_secs(60);

/// Pooled per-endpoint HTTP/3 multiplexed client sender.
#[derive(Clone)]
pub(crate) struct H3ConnHandle {
    pub(crate) send: h3::client::SendRequest<h3_quinn::OpenStreams, Bytes>,
    pub(crate) conn: quinn::Connection,
}

impl std::fmt::Debug for H3ConnHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("H3ConnHandle")
            .field("remote", &self.conn.remote_address())
            .field("closed", &self.conn.close_reason().is_some())
            .finish_non_exhaustive()
    }
}

impl H3ConnHandle {
    pub(crate) fn is_usable(&self) -> bool {
        self.conn.close_reason().is_none()
    }
}

/// Shared QUIC client endpoint configured with `aws-lc-rs`, ALPN `h3`, and `windlord-quinn` CC.
pub(crate) struct H3ClientState {
    endpoint: AsyncMutex<Option<Endpoint>>,
    client_config: ClientConfig,
    telemetry: Arc<ProbTelemetryCollector>,
    is_v6: bool,
    max_window_bytes: u64,
}

impl std::fmt::Debug for H3ClientState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("H3ClientState")
            .field("is_v6", &self.is_v6)
            .field("max_window_bytes", &self.max_window_bytes)
            .finish_non_exhaustive()
    }
}

impl H3ClientState {
    /// Builds a lazy HTTP/3 client configuration (`Endpoint` socket is bound on first H3 dial so
    /// TCP-only pools allocate zero UDP file descriptors).
    pub(crate) fn new(
        mtls: Option<&EdgeOriginMtls>,
        pqc_strict: bool,
        max_window_bytes: u64,
        congestion: H3CongestionAlgo,
        is_v6: bool,
    ) -> Result<Self, UpstreamError> {
        let clamped_win = max_window_bytes.clamp(65_536, MAX_H3_MAX_WINDOW_BYTES);
        let tls_cfg = build_h3_client_tls_config(mtls, pqc_strict)?;
        let quic_crypto = QuicClientConfig::try_from(tls_cfg)
            .map_err(|err| UpstreamError::TlsConfig(format!("invalid QUIC TLS config: {err}")))?;

        let telemetry = Arc::new(ProbTelemetryCollector::new());
        let mut transport = TransportConfig::default();
        transport.congestion_controller_factory(build_controller_factory_with_telemetry(
            H3TransportOptions {
                congestion,
                max_window_bytes: clamped_win,
            },
            Some(Arc::clone(&telemetry)),
        ));
        let win_varint = VarInt::from_u32(u32::try_from(clamped_win).unwrap_or(u32::MAX));
        transport.receive_window(win_varint);
        transport.stream_receive_window(win_varint);
        transport.send_window(clamped_win);
        transport.keep_alive_interval(Some(Duration::from_secs(15)));

        let mut client_config = ClientConfig::new(Arc::new(quic_crypto));
        client_config.transport_config(Arc::new(transport));

        Ok(Self {
            endpoint: AsyncMutex::new(None),
            client_config,
            telemetry,
            is_v6,
            max_window_bytes: clamped_win,
        })
    }

    pub(crate) fn last_cong_q_ema(&self) -> u16 {
        self.telemetry.snapshot().last_cong_q_ema
    }

    async fn get_or_bind_endpoint(&self) -> Result<Endpoint, UpstreamError> {
        let mut guard = self.endpoint.lock().await;
        if let Some(ep) = guard.as_ref() {
            return Ok(ep.clone());
        }
        let bind_addr = if self.is_v6 {
            SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0)
        } else {
            SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)
        };
        let sock = socket2::Socket::new(
            socket2::Domain::for_address(bind_addr),
            socket2::Type::DGRAM,
            Some(socket2::Protocol::UDP),
        )?;
        sock.set_nonblocking(true)?;
        tune_udp_socket_buffers(&sock, self.max_window_bytes);
        sock.bind(&socket2::SockAddr::from(bind_addr))?;
        let std_udp: std::net::UdpSocket = sock.into();
        let endpoint = Endpoint::new(
            EndpointConfig::default(),
            None,
            std_udp,
            Arc::new(TokioRuntime),
        )?;
        *guard = Some(endpoint.clone());
        Ok(endpoint)
    }

    /// Resolves `addr`, opens a QUIC + `h3` connection within `handshake_timeout`, and spawns its
    /// background H3 driver task.
    pub(crate) async fn connect(
        &self,
        addr: &str,
        sni: &str,
        handshake_timeout: Duration,
    ) -> Result<H3ConnHandle, UpstreamError> {
        let remote = resolve_first_addr(addr, handshake_timeout).await?;
        let endpoint = self.get_or_bind_endpoint().await?;
        let connecting = endpoint
            .connect_with(self.client_config.clone(), remote, sni)
            .map_err(|err| UpstreamError::Protocol(format!("QUIC connect error: {err}")))?;
        let conn = tokio::time::timeout(handshake_timeout, connecting)
            .await
            .map_err(|_| UpstreamError::Timeout)?
            .map_err(|err| UpstreamError::Protocol(format!("QUIC handshake failed: {err}")))?;

        let quinn_conn = h3_quinn::Connection::new(conn.clone());
        let (mut driver, send) = tokio::time::timeout(
            handshake_timeout,
            h3::client::builder().build::<_, _, Bytes>(quinn_conn),
        )
        .await
        .map_err(|_| UpstreamError::Timeout)?
        .map_err(|err| UpstreamError::Protocol(format!("H3 client setup failed: {err}")))?;

        tokio::spawn(async move {
            let err = std::future::poll_fn(|cx| driver.poll_close(cx)).await;
            tracing::debug!(error = %err, "upstream H3 connection driver closed");
        });

        Ok(H3ConnHandle { send, conn })
    }
}

/// Sends a single HTTP request over an established [`H3ConnHandle`], returning a streaming
/// [`Response<BoxBody>`] as soon as response headers arrive (accurate TTFB).
pub(crate) async fn send_on_h3_handle(
    mut handle: H3ConnHandle,
    req: Request<BoxBody>,
    fallback_authority: &str,
    endpoint: Arc<EndpointState>,
) -> Result<Response<BoxBody>, UpstreamError> {
    let (mut parts, mut body) = req.into_parts();
    parts.version = http::Version::HTTP_3;
    if parts.uri.scheme().is_none() || parts.uri.authority().is_none() {
        let host_owned = parts
            .headers
            .get(http::header::HOST)
            .and_then(|v| v.to_str().ok())
            .filter(|s| !s.is_empty())
            .map(str::to_owned);
        let auth = host_owned.as_deref().unwrap_or(fallback_authority);
        let path = parts
            .uri
            .path_and_query()
            .map_or("/", http::uri::PathAndQuery::as_str);
        if let Ok(uri) = format!("https://{auth}{path}").parse::<http::Uri>() {
            parts.uri = uri;
        }
    }
    parts.headers.remove(http::header::HOST);
    parts.headers.remove(http::header::CONNECTION);
    parts.headers.remove(http::header::TRANSFER_ENCODING);
    parts.headers.remove("keep-alive");

    let head_req = Request::from_parts(parts, ());
    let mut stream = handle
        .send
        .send_request(head_req)
        .await
        .map_err(|err| UpstreamError::Protocol(format!("H3 send_request failed: {err}")))?;

    while let Some(frame_res) = body.frame().await {
        let frame = frame_res?;
        if let Some(data) = frame.into_data().ok().filter(|d| !d.is_empty()) {
            stream
                .send_data(data)
                .await
                .map_err(|err| UpstreamError::Protocol(format!("H3 send_data failed: {err}")))?;
        }
    }
    stream
        .finish()
        .await
        .map_err(|err| UpstreamError::Protocol(format!("H3 finish failed: {err}")))?;

    let resp = stream
        .recv_response()
        .await
        .map_err(|err| UpstreamError::Protocol(format!("H3 recv_response failed: {err}")))?;
    let (resp_parts, ()) = resp.into_parts();
    Ok(Response::from_parts(
        resp_parts,
        BoxBody::boxed(H3ResponseBody { stream, endpoint }),
    ))
}

struct H3ResponseBody {
    stream: h3::client::RequestStream<h3_quinn::BidiStream<Bytes>, Bytes>,
    endpoint: Arc<EndpointState>,
}

impl Body for H3ResponseBody {
    type Data = Bytes;
    type Error = UpstreamError;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        match self.stream.poll_recv_data(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Ok(Some(mut buf))) => {
                let bytes = buf.copy_to_bytes(buf.remaining());
                self.endpoint.record_rx_bytes(bytes.len() as u64);
                Poll::Ready(Some(Ok(Frame::data(bytes))))
            }
            Poll::Ready(Ok(None)) => Poll::Ready(None),
            Poll::Ready(Err(err)) => Poll::Ready(Some(Err(UpstreamError::Protocol(format!(
                "H3 recv_data failed: {err}"
            ))))),
        }
    }
}

fn build_h3_client_tls_config(
    mtls: Option<&EdgeOriginMtls>,
    pqc_strict: bool,
) -> Result<rustls::ClientConfig, UpstreamError> {
    let mut roots = RootCertStore::empty();
    if let Some(ca_pem) = mtls.and_then(|m| m.ca_pem.as_deref()) {
        let ca_certs: Vec<CertificateDer<'static>> =
            CertificateDer::pem_slice_iter(ca_pem.as_bytes())
                .collect::<Result<Vec<_>, _>>()
                .map_err(|err| UpstreamError::TlsConfig(format!("invalid origin CA PEM: {err}")))?;
        if ca_certs.is_empty() {
            return Err(UpstreamError::TlsConfig(
                "origin_mtls.ca_pem contained no certificates".to_owned(),
            ));
        }
        for cert in ca_certs {
            roots
                .add(cert)
                .map_err(|err| UpstreamError::TlsConfig(format!("failed to add CA cert: {err}")))?;
        }
    } else {
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    }

    let provider = nozdormu_proto::tls::provider_for_pqc_strict(pqc_strict);
    let builder = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|err| UpstreamError::TlsConfig(err.to_string()))?
        .with_root_certificates(roots);

    let mut cfg = if let Some(mtls_cfg) = mtls {
        let client_chain: Vec<CertificateDer<'static>> =
            CertificateDer::pem_slice_iter(mtls_cfg.client_cert_pem.as_bytes())
                .collect::<Result<Vec<_>, _>>()
                .map_err(|err| {
                    UpstreamError::TlsConfig(format!("invalid origin client cert PEM: {err}"))
                })?;
        if client_chain.is_empty() {
            return Err(UpstreamError::TlsConfig(
                "origin_mtls.client_cert_pem contained no certificates".to_owned(),
            ));
        }
        let client_key = Zeroizing::new(
            PrivateKeyDer::from_pem_slice(mtls_cfg.client_key_pem.as_bytes()).map_err(|err| {
                UpstreamError::TlsConfig(format!("invalid origin client key PEM: {err}"))
            })?,
        );
        builder
            .with_client_auth_cert(client_chain, client_key.clone_key())
            .map_err(|err| UpstreamError::TlsConfig(format!("origin mTLS cert/key error: {err}")))?
    } else {
        builder.with_no_client_auth()
    };

    cfg.alpn_protocols = vec![b"h3".to_vec()];
    Ok(cfg)
}

async fn resolve_first_addr(addr: &str, timeout: Duration) -> Result<SocketAddr, UpstreamError> {
    if let Ok(sock) = addr.parse::<SocketAddr>() {
        return Ok(sock);
    }
    let mut addrs = tokio::time::timeout(timeout, tokio::net::lookup_host(addr))
        .await
        .map_err(|_| UpstreamError::Timeout)??;
    addrs.next().ok_or_else(|| UpstreamError::InvalidEndpoint {
        addr: addr.to_owned(),
        reason: "DNS resolution returned no addresses",
    })
}
