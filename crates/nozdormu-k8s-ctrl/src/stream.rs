use std::convert::Infallible;
use std::sync::Arc;
use std::time::Duration;

use bytes::{Bytes, BytesMut};
use futures_util::stream;
use http::header::CONTENT_TYPE;
use http::{Method, Request, Response, StatusCode};
use http_body_util::{BodyExt as _, Full, StreamBody, combinators::UnsyncBoxBody};
use hyper::body::{Frame, Incoming};
use nozdormu_gateway_ir::{EndpointDelta, GatewaySnapshot, ProviderEvent};
use nozdormu_proto::framing::WATCH_CONTENT_TYPE;
use nozdormu_proto::{
    CAP_GATEWAY_V3, CtrlToEdgeFrame, EdgeToCtrlFrame, NodeId, encode_frame, try_decode_frame,
};
use tokio::sync::{Mutex, broadcast};

use crate::{K8sCtrlError, tls::Peer};

#[derive(Clone)]
enum Publication {
    Snapshot(Bytes),
    Delta(Bytes),
}

pub(super) struct Distribution {
    snapshot: Option<Box<GatewaySnapshot>>,
    encoded: Option<Bytes>,
    updates: broadcast::Sender<Publication>,
}

impl Distribution {
    pub(super) fn new() -> Self {
        Self {
            snapshot: None,
            encoded: None,
            updates: broadcast::channel(16).0,
        }
    }

    pub(super) fn sessions(&self) -> usize {
        self.updates.receiver_count()
    }

    fn full(&mut self) -> Result<Option<Bytes>, K8sCtrlError> {
        if let Some(encoded) = &self.encoded {
            return Ok(Some(encoded.clone()));
        }
        let Some(snapshot) = &self.snapshot else {
            return Ok(None);
        };
        let bytes = Bytes::from(encode_frame(&CtrlToEdgeFrame::GatewaySnapshotV3 {
            generation: snapshot.generation,
            revision: snapshot.revision,
            payload_json: serde_json::to_vec(snapshot)?,
        })?);
        self.encoded = Some(bytes.clone());
        Ok(Some(bytes))
    }

    pub(super) fn publish(&mut self, event: ProviderEvent) -> Result<(), K8sCtrlError> {
        let next = self
            .snapshot
            .as_ref()
            .map_or(1, |s| s.revision.saturating_add(1));
        let publication = match event {
            ProviderEvent::FullSnapshot(mut new) => {
                new.revision = next.max(new.revision);
                self.snapshot = Some(new);
                self.encoded = None;
                let Some(bytes) = self.full()? else {
                    return Ok(());
                };
                Publication::Snapshot(bytes)
            }
            ProviderEvent::EndpointDelta(delta) => {
                let Some(snapshot) = &mut self.snapshot else {
                    return Ok(());
                };
                let bytes = Bytes::from(encode_frame(&CtrlToEdgeFrame::EndpointDeltaV3 {
                    revision: next,
                    payload_json: serde_json::to_vec(&delta)?,
                })?);
                match delta {
                    EndpointDelta::UpsertPoolEndpoints { pool_id, endpoints } => {
                        let Some(pool) = snapshot
                            .upstreams
                            .iter_mut()
                            .find(|pool| pool.id == pool_id)
                        else {
                            return Ok(());
                        };
                        pool.endpoints = endpoints;
                    }
                    EndpointDelta::RemovePool(id) => {
                        snapshot.upstreams.retain(|pool| pool.id != id);
                    }
                    EndpointDelta::UpdateSelfEndpoints(endpoints) => {
                        let Some(ring) = &mut snapshot.shield_ring else {
                            return Ok(());
                        };
                        ring.self_endpoints = endpoints;
                    }
                }
                snapshot.revision = next;
                self.encoded = None;
                Publication::Delta(bytes)
            }
            ProviderEvent::Purge(_) | ProviderEvent::Prefetch(_) => return Ok(()),
        };
        let _ = self.updates.send(publication);
        Ok(())
    }
}

struct Session {
    peer: Peer,
    state: Arc<Mutex<Distribution>>,
    input: Incoming,
    buffer: BytesMut,
    updates: Option<broadcast::Receiver<Publication>>,
}

fn accepts_hello(peer: &NodeId, frame: EdgeToCtrlFrame) -> bool {
    matches!(frame, EdgeToCtrlFrame::Hello {node_id, capabilities, ..}
        if &node_id == peer && capabilities.iter().any(|cap| cap == CAP_GATEWAY_V3))
}

impl Session {
    async fn read(input: &mut Incoming, buffer: &mut BytesMut) -> Option<EdgeToCtrlFrame> {
        loop {
            if let Some(frame) = try_decode_frame(buffer, 16 * 1024).ok()? {
                return Some(frame);
            }
            let bytes = input.frame().await?.ok()?.into_data().ok()?;
            buffer.extend_from_slice(&bytes);
        }
    }

    async fn next(&mut self) -> Option<Bytes> {
        if self.updates.is_none() {
            let hello = tokio::time::timeout(
                Duration::from_secs(10),
                Self::read(&mut self.input, &mut self.buffer),
            )
            .await
            .ok()??;
            if !accepts_hello(&self.peer.node, hello) {
                return None;
            }
            if let Err(error) = self.peer.authorize(true).await {
                tracing::warn!(%error, node = %self.peer.node, "WatchHub peer rejected");
                return None;
            }
            let mut state = self.state.lock().await;
            self.updates = Some(state.updates.subscribe());
            if let Some(bytes) = state.full().ok()? {
                return Some(bytes);
            }
        }
        let updates = self.updates.as_mut()?;
        tokio::select! {
            data = updates.recv() => match data.ok()? {
                Publication::Snapshot(bytes) => {
                    self.peer.authorize(false).await.ok()?;
                    Some(bytes)
                }
                Publication::Delta(bytes) => Some(bytes),
            },
            frame = Self::read(&mut self.input, &mut self.buffer) => {
                let EdgeToCtrlFrame::Ping(nonce) = frame? else { return None };
                encode_frame(&CtrlToEdgeFrame::Pong(nonce)).ok().map(Bytes::from)
            }
        }
    }
}

pub(super) type Body = UnsyncBoxBody<Bytes, Infallible>;

pub(super) fn empty(status: StatusCode) -> Response<Body> {
    let mut response = Response::new(Full::new(Bytes::new()).boxed_unsync());
    *response.status_mut() = status;
    response
}

pub(super) fn watch(
    req: Request<Incoming>,
    peer: Peer,
    state: Arc<Mutex<Distribution>>,
) -> Response<Body> {
    if req.method() != Method::POST || req.uri().path() != "/hub/v1/stream" {
        return empty(StatusCode::NOT_FOUND);
    }
    if req
        .headers()
        .get(CONTENT_TYPE)
        .is_none_or(|v| v != WATCH_CONTENT_TYPE)
    {
        return empty(StatusCode::UNSUPPORTED_MEDIA_TYPE);
    }
    let session = Session {
        peer,
        state,
        input: req.into_body(),
        buffer: BytesMut::new(),
        updates: None,
    };
    let stream = stream::unfold(session, |mut session| async move {
        let bytes = session.next().await?;
        Some((Ok::<_, Infallible>(Frame::data(bytes)), session))
    });
    let mut response = Response::new(StreamBody::new(stream).boxed_unsync());
    response.headers_mut().insert(
        CONTENT_TYPE,
        http::HeaderValue::from_static(WATCH_CONTENT_TYPE),
    );
    response
}

#[cfg(test)]
mod tests {
    use super::*;
    use nozdormu_proto::Revision;

    #[test]
    fn only_the_authenticated_gateway_node_can_subscribe() {
        let node = NodeId::new("edge-a");
        let hello = |name: &str, capabilities| EdgeToCtrlFrame::Hello {
            node_id: NodeId::new(name),
            last_seen_rev: Revision::ZERO,
            capabilities,
        };
        let caps = vec![CAP_GATEWAY_V3.to_owned()];
        assert!(accepts_hello(&node, hello("edge-a", caps.clone())));
        assert!(!accepts_hello(&node, hello("edge-b", caps)));
        assert!(!accepts_hello(&node, hello("edge-a", Vec::new())));
        assert!(!accepts_hello(&node, EdgeToCtrlFrame::Ping(1)));
    }
}
