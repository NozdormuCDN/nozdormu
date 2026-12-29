use super::{Client, CredentialKind, Driver, Error, Exchange, ParsedEndpoint, TIMEOUT, tls};
use bytes::{Bytes, BytesMut};
use http::header::{CONTENT_TYPE, HOST};
use http::{Request, StatusCode};
use http_body_util::BodyExt as _;
use hyper::body::{Body, Frame, Incoming};
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use nozdormu_proto::framing::WATCH_CONTENT_TYPE;
use nozdormu_proto::{
    CtrlToDnsFrame, CtrlToEdgeFrame, DEFAULT_MAX_FRAME_BYTES, DnsToCtrlFrame, EdgeToCtrlFrame,
    NodeRole, Revision, encode_frame, try_decode_frame,
};
use serde::{Serialize, de::DeserializeOwned};
use std::convert::Infallible;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;
use time::OffsetDateTime;
use tokio::sync::mpsc;
use tokio::time::{Instant, timeout};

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

#[doc = "Send an encoded WatchHub frame on a bounded stream."]
#[doc = "# Errors"]
#[doc = "Returns framing or connection errors."]
pub async fn send_frame(tx: &mpsc::Sender<Bytes>, frame: &impl Serialize) -> Result<(), Error> {
    tx.send(Bytes::from(encode_frame(frame)?))
        .await
        .map_err(|_| Error::Protocol("outbound WatchHub channel closed"))
}

#[doc = "Protocol-specific proof that the Hub accepted the agent Hello."]
pub trait WatchFrame: DeserializeOwned {
    #[doc = "Check the first message before committing a replacement identity."]
    fn confirms_session(&self) -> bool;
}

impl WatchFrame for CtrlToEdgeFrame {
    fn confirms_session(&self) -> bool {
        matches!(
            self,
            Self::FullSnapshot(_)
                | Self::FullSnapshotV2(_)
                | Self::DeltaBatch { .. }
                | Self::DeltaBatchV2 { .. }
        )
    }
}
impl WatchFrame for CtrlToDnsFrame {
    fn confirms_session(&self) -> bool {
        matches!(
            self,
            Self::FullSnapshot(_)
                | Self::FullSnapshotV2(_)
                | Self::DeltaBatch { .. }
                | Self::DeltaBatchV2 { .. }
        )
    }
}

#[doc = "A verified H2 session, kept alive until its replacement is registered."]
pub struct Watch<T> {
    _driver: Driver,
    tx: mpsc::Sender<Bytes>,
    body: Incoming,
    buffer: BytesMut,
    first: Option<T>,
    renew_at: Instant,
    retry: Duration,
}

impl Client<'_> {
    #[doc = "Join from the last applied revision and recover pending credentials."]
    #[doc = "# Errors"]
    #[doc = "Fails if registration, authentication or the initial snapshot fails."]
    pub async fn watch<T: WatchFrame>(
        &self,
        rev: Revision,
        capabilities: &[String],
    ) -> Result<Watch<T>, Error> {
        let connect = || timeout(TIMEOUT, self.connect(rev, capabilities, false));
        match connect().await? {
            Err(Error::MissingJoinToken) => {
                self.ensure().await?;
                connect().await?
            }
            result => result,
        }
    }

    async fn connect<T: WatchFrame>(
        &self,
        rev: Revision,
        capabilities: &[String],
        rotate: bool,
    ) -> Result<Watch<T>, Error> {
        let endpoint = ParsedEndpoint::secure(self.watch_url)?;
        let ca = self.ca()?;
        let (mut pending, staged) = match self.resume(CredentialKind::Agent)? {
            Some((request, staged)) => (Some(request), staged),
            None => (None, None),
        };
        let resume_rotation = !rotate && pending.is_some() && staged.is_none();
        let credentials = if let Some(staged) = staged {
            staged
        } else {
            let current = self
                .current(CredentialKind::Agent)?
                .ok_or(Error::MissingJoinToken)?;
            if rotate {
                drop(pending);
                let exchange = Exchange {
                    endpoint: &endpoint,
                    tls: tls::mtls(&current, ca.as_deref())?,
                    kind: CredentialKind::Agent,
                    bootstrap: None,
                };
                let (request, staged) = self.issue(&exchange).await?;
                pending = Some(request);
                staged
            } else {
                current
            }
        };
        let config = tls::mtls(&credentials, ca.as_deref())?;
        let node_id = self.node_id.clone();
        let capabilities = capabilities.to_vec();
        let (path, hello) = match self.role {
            NodeRole::Edge => (
                "/hub/v1/stream",
                encode_frame(&EdgeToCtrlFrame::Hello {
                    node_id,
                    last_seen_rev: rev,
                    capabilities,
                })?,
            ),
            NodeRole::Dns => (
                "/hub/v1/dns-stream",
                encode_frame(&DnsToCtrlFrame::Hello {
                    node_id,
                    last_seen_rev: rev,
                    capabilities,
                })?,
            ),
        };
        let mut watch = Watch::open(&endpoint, config, path, hello, credentials.renew_at).await?;
        if let Some(request) = pending {
            if resume_rotation {
                watch.request_rotation();
            } else {
                request.activate()?;
            }
        }
        Ok(watch)
    }
}

impl<T: WatchFrame> Watch<T> {
    async fn open(
        endpoint: &ParsedEndpoint,
        config: std::sync::Arc<rustls::ClientConfig>,
        path: &'static str,
        hello: Vec<u8>,
        renew_at: i64,
    ) -> Result<Self, Error> {
        let stream = TokioIo::new(endpoint.connect(config).await?);
        let (mut sender, driver) = hyper::client::conn::http2::Builder::new(TokioExecutor::new())
            .timer(TokioTimer::new())
            .keep_alive_interval(Duration::from_secs(20))
            .keep_alive_timeout(Duration::from_secs(10))
            .handshake(stream)
            .await?;
        let driver = Driver(tokio::spawn(driver));
        let (tx, rx) = mpsc::channel(128);
        let request = Request::post(path)
            .header(HOST, &endpoint.host_header)
            .header(CONTENT_TYPE, WATCH_CONTENT_TYPE)
            .body(ChannelBody { rx })?;
        let response = sender.send_request(request).await?;
        if response.status() != StatusCode::OK {
            return Err(Error::Rejected(response.status()));
        }
        if response
            .headers()
            .get(CONTENT_TYPE)
            .is_none_or(|v| v != WATCH_CONTENT_TYPE)
        {
            return Err(Error::Protocol("incompatible WatchHub stream schema"));
        }
        tx.send(Bytes::from(hello))
            .await
            .map_err(|_| Error::Protocol("WatchHub closed before Hello"))?;
        let remaining = renew_at.saturating_sub(OffsetDateTime::now_utc().unix_timestamp());
        let mut watch = Self {
            _driver: driver,
            tx,
            body: response.into_body(),
            buffer: BytesMut::with_capacity(8192),
            first: None,
            renew_at: Instant::now()
                + Duration::from_secs(u64::try_from(remaining).unwrap_or_default()),
            retry: Duration::from_secs(1),
        };
        let first = watch.receive().await?;
        if !first.confirms_session() {
            return Err(Error::Protocol("expected a snapshot or delta after Hello"));
        }
        watch.first = Some(first);

        Ok(watch)
    }

    #[doc = "A bounded sender for the currently accepted stream."]
    #[must_use]
    pub fn sender(&self) -> &mpsc::Sender<Bytes> {
        &self.tx
    }

    #[doc = "Next renewal or retry deadline."]
    #[must_use]
    pub fn renew_at(&self) -> Instant {
        self.renew_at
    }

    #[doc = "Schedule an immediate node-owned renewal."]
    pub fn request_rotation(&mut self) {
        self.renew_at = Instant::now();
    }

    #[doc = "Connect with a staged credential before dropping the previous stream."]
    #[doc = "# Errors"]
    #[doc = "Retains the current stream and schedules retry on issuance or replacement failure."]
    pub async fn rotate(
        &mut self,
        client: &Client<'_>,
        rev: Revision,
        capabilities: &[String],
    ) -> Result<(), Error> {
        let result = timeout(TIMEOUT, client.connect(rev, capabilities, true))
            .await
            .map_err(Error::from)
            .and_then(std::convert::identity);
        match result {
            Ok(next) => {
                *self = next;
                Ok(())
            }
            Err(error) => {
                self.renew_at = Instant::now() + self.retry;
                self.retry = (self.retry * 2).min(Duration::from_secs(60));
                Err(error)
            }
        }
    }

    #[doc = "Receive a complete control message, retaining partial frames across cancellation."]
    #[doc = "# Errors"]
    #[doc = "Rejects malformed frames and reports end of stream."]
    pub async fn receive(&mut self) -> Result<T, Error> {
        if let Some(first) = self.first.take() {
            return Ok(first);
        }
        loop {
            if let Some(message) = try_decode_frame(&mut self.buffer, DEFAULT_MAX_FRAME_BYTES)? {
                return Ok(message);
            }
            let frame = self
                .body
                .frame()
                .await
                .ok_or(Error::Protocol("WatchHub closed H2 stream"))??;
            if let Ok(bytes) = frame.into_data() {
                if self.buffer.len().saturating_add(bytes.len()) > DEFAULT_MAX_FRAME_BYTES * 2 {
                    return Err(Error::Protocol("inbound frame buffer overflow"));
                }
                self.buffer.extend_from_slice(&bytes);
            }
        }
    }
}
