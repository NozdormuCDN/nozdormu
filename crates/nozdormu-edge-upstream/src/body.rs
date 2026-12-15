//! Streaming HTTP body types and HTTP/1.1 connection-reclaim wrapper.

use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use bytes::Bytes;
use http_body_util::{BodyExt as _, Empty, Full, combinators::BoxBody as HyperBoxBody};
use hyper::body::{Body, Frame, SizeHint};
use hyper::client::conn::http1;

use crate::error::UpstreamError;
use crate::pool::EndpointState;

/// Streaming boxed body used across `nozdormu-edge-upstream` and `nozdormu-edge-proxy`.
pub type BoxBody = HyperBoxBody<Bytes, UpstreamError>;

/// Creates an empty [`BoxBody`].
#[must_use]
pub fn empty_body() -> BoxBody {
    Empty::<Bytes>::new()
        .map_err(|never| match never {})
        .boxed()
}

/// Creates a [`BoxBody`] backed by a single [`Bytes`] chunk.
#[must_use]
pub fn full_body(bytes: impl Into<Bytes>) -> BoxBody {
    Full::new(bytes.into())
        .map_err(|never| match never {})
        .boxed()
}

/// Wraps a streaming HTTP/1.1 response body and returns the `http1::SendRequest` back to the
/// endpoint's LIFO idle pool once the response stream finishes cleanly.
pub(crate) struct ReclaimH1Body {
    inner: BoxBody,
    reclaim: Option<(http1::SendRequest<BoxBody>, Arc<EndpointState>)>,
}

impl ReclaimH1Body {
    pub(crate) fn new(
        inner: BoxBody,
        sender: http1::SendRequest<BoxBody>,
        endpoint: Arc<EndpointState>,
    ) -> Self {
        Self {
            inner,
            reclaim: Some((sender, endpoint)),
        }
    }

    fn return_sender(&mut self) {
        if let Some((sender, endpoint)) = self.reclaim.take()
            && !sender.is_closed()
        {
            endpoint.push_h1_idle(sender);
        }
    }
}

impl Body for ReclaimH1Body {
    type Data = Bytes;
    type Error = UpstreamError;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        let poll = Pin::new(&mut self.inner).poll_frame(cx);
        match &poll {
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
