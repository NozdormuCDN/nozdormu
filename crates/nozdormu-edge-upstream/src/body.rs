//! Streaming HTTP body types and HTTP/1.1 connection-reclaim wrapper.

use std::collections::VecDeque;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use bytes::Bytes;
use http_body_util::combinators::BoxBody as HyperBoxBody;
use hyper::body::{Body, Frame, Incoming, SizeHint};
use hyper::client::conn::http1;

use crate::direct_h1::DirectH1Body;
use crate::error::UpstreamError;
use crate::pool::EndpointState;

/// Concrete streaming body enum used across `nozdormu-edge-upstream` and `nozdormu-edge-proxy`.
///
/// Eliminates heap `Box<dyn Body>` allocations for empty bodies, single-chunk buffers, raw
/// `hyper::body::Incoming` streams, and multi-frame WAF buffers, while keeping a `Dynamic`
/// fallback for rare streaming bodies.
#[derive(Default)]
pub enum EdgeBody {
    /// Empty body (`is_end_stream() == true`, exact size 0).
    #[default]
    Empty,
    /// Single refcounted [`Bytes`] chunk.
    Full(Option<Bytes>),
    /// Zero-allocation wrapper over Hyper's [`Incoming`] stream.
    Incoming(Incoming),
    /// Multi-frame queue preserved across WAF body inspection.
    Frames(VecDeque<Bytes>),
    /// Pooled HTTP/1.1 upstream response body that returns its connection on clean EOF.
    ReclaimH1(Box<ReclaimH1Inner>),
    /// Inline direct HTTP/1.1 upstream response body backed by the worker-local pool.
    DirectH1(Box<DirectH1Body>),
    /// Type-erased fallback for streaming compression, cache channels, and HTTP/3 receive streams.
    Dynamic(HyperBoxBody<Bytes, UpstreamError>),
}

impl std::fmt::Debug for EdgeBody {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Empty => f.write_str("EdgeBody::Empty"),
            Self::Full(opt) => f.debug_tuple("EdgeBody::Full").field(opt).finish(),
            Self::Incoming(_) => f.write_str("EdgeBody::Incoming"),
            Self::Frames(q) => f.debug_tuple("EdgeBody::Frames").field(&q.len()).finish(),
            Self::ReclaimH1(_) => f.write_str("EdgeBody::ReclaimH1"),
            Self::DirectH1(_) => f.write_str("EdgeBody::DirectH1"),
            Self::Dynamic(_) => f.write_str("EdgeBody::Dynamic"),
        }
    }
}

/// Alias kept across the workspace for backwards compatibility with existing signatures.
pub type BoxBody = EdgeBody;

impl EdgeBody {
    /// Wraps a raw [`Incoming`] body with zero heap allocation.
    #[must_use]
    pub const fn incoming(inner: Incoming) -> Self {
        Self::Incoming(inner)
    }

    /// Wraps a queue of [`Bytes`] frames with zero heap allocation for the body wrapper itself.
    #[must_use]
    pub const fn frames(frames: VecDeque<Bytes>) -> Self {
        Self::Frames(frames)
    }

    /// Boxes a custom streaming body into [`EdgeBody::Dynamic`].
    #[must_use]
    pub fn boxed<B>(body: B) -> Self
    where
        B: Body<Data = Bytes, Error = UpstreamError> + Send + Sync + 'static,
    {
        Self::Dynamic(HyperBoxBody::new(body))
    }

    pub(crate) fn reclaim_h1(
        inner: Incoming,
        sender: http1::SendRequest<Self>,
        endpoint: Arc<EndpointState>,
    ) -> Self {
        Self::ReclaimH1(Box::new(ReclaimH1Inner {
            inner,
            reclaim: Some((sender, endpoint)),
        }))
    }

    pub(crate) fn counted_incoming(inner: Incoming, endpoint: Arc<EndpointState>) -> Self {
        Self::boxed(CountedIncoming { inner, endpoint })
    }
}

struct CountedIncoming {
    inner: Incoming,
    endpoint: Arc<EndpointState>,
}

impl Body for CountedIncoming {
    type Data = Bytes;
    type Error = UpstreamError;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        let poll = Pin::new(&mut self.inner)
            .poll_frame(cx)
            .map(|opt| opt.map(|res| res.map_err(UpstreamError::Hyper)));
        if let Poll::Ready(Some(Ok(ref frame))) = poll
            && let Some(data) = frame.data_ref()
        {
            self.endpoint.record_rx_bytes(data.len() as u64);
        }
        poll
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.inner.size_hint()
    }
}

impl From<HyperBoxBody<Bytes, UpstreamError>> for EdgeBody {
    fn from(body: HyperBoxBody<Bytes, UpstreamError>) -> Self {
        Self::Dynamic(body)
    }
}

impl Body for EdgeBody {
    type Data = Bytes;
    type Error = UpstreamError;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        match &mut *self {
            Self::Empty => Poll::Ready(None),
            Self::Full(slot) => match slot.take() {
                Some(bytes) if !bytes.is_empty() => Poll::Ready(Some(Ok(Frame::data(bytes)))),
                _ => Poll::Ready(None),
            },
            Self::Incoming(inc) => Pin::new(inc)
                .poll_frame(cx)
                .map(|opt| opt.map(|res| res.map_err(UpstreamError::Hyper))),
            Self::Frames(queue) => match queue.pop_front() {
                Some(bytes) => Poll::Ready(Some(Ok(Frame::data(bytes)))),
                None => Poll::Ready(None),
            },
            Self::ReclaimH1(inner) => Pin::new(&mut **inner).poll_frame(cx),
            Self::DirectH1(inner) => Pin::new(&mut **inner).poll_frame(cx),
            Self::Dynamic(dyn_body) => Pin::new(dyn_body).poll_frame(cx),
        }
    }

    fn is_end_stream(&self) -> bool {
        match self {
            Self::Empty => true,
            Self::Full(slot) => slot.as_ref().is_none_or(Bytes::is_empty),
            Self::Incoming(inc) => inc.is_end_stream(),
            Self::Frames(queue) => queue.is_empty(),
            Self::ReclaimH1(inner) => inner.inner.is_end_stream(),
            Self::DirectH1(inner) => inner.is_end_stream(),
            Self::Dynamic(dyn_body) => dyn_body.is_end_stream(),
        }
    }

    fn size_hint(&self) -> SizeHint {
        match self {
            Self::Empty => SizeHint::with_exact(0),
            Self::Full(slot) => {
                let len = slot.as_ref().map_or(0, Bytes::len);
                SizeHint::with_exact(len as u64)
            }
            Self::Incoming(inc) => inc.size_hint(),
            Self::Frames(queue) => {
                let total: u64 = queue.iter().map(|b| b.len() as u64).sum();
                SizeHint::with_exact(total)
            }
            Self::ReclaimH1(inner) => inner.inner.size_hint(),
            Self::DirectH1(inner) => inner.size_hint(),
            Self::Dynamic(dyn_body) => dyn_body.size_hint(),
        }
    }
}

/// Creates an empty [`BoxBody`] with zero heap allocation.
#[must_use]
pub const fn empty_body() -> BoxBody {
    EdgeBody::Empty
}

/// Creates a [`BoxBody`] backed by a single [`Bytes`] chunk with zero heap allocation.
#[must_use]
pub fn full_body(bytes: impl Into<Bytes>) -> BoxBody {
    let b = bytes.into();
    if b.is_empty() {
        EdgeBody::Empty
    } else {
        EdgeBody::Full(Some(b))
    }
}

/// Inner state of a streaming HTTP/1.1 response body that returns its `http1::SendRequest` back
/// to the endpoint's LIFO idle pool once the response stream finishes cleanly.
pub struct ReclaimH1Inner {
    inner: Incoming,
    reclaim: Option<(http1::SendRequest<BoxBody>, Arc<EndpointState>)>,
}

impl ReclaimH1Inner {
    fn return_sender(&mut self) {
        if let Some((sender, endpoint)) = self.reclaim.take()
            && !sender.is_closed()
        {
            endpoint.push_h1_idle(sender);
        }
    }
}

impl Body for ReclaimH1Inner {
    type Data = Bytes;
    type Error = UpstreamError;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        let poll = Pin::new(&mut self.inner)
            .poll_frame(cx)
            .map(|opt| opt.map(|res| res.map_err(UpstreamError::Hyper)));
        match &poll {
            Poll::Ready(Some(Ok(frame))) => {
                if let (Some((_, endpoint)), Some(data)) = (&self.reclaim, frame.data_ref()) {
                    endpoint.record_rx_bytes(data.len() as u64);
                }
            }
            Poll::Ready(None) => {
                self.return_sender();
            }
            Poll::Ready(Some(Err(_))) => {
                // Drop sender rather than returning a broken connection to the pool.
                self.reclaim = None;
            }
            _ => {}
        }
        poll
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.inner.size_hint()
    }
}
