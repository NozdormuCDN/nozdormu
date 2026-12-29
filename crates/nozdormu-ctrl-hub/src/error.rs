//! Error types returned by `nozdormu-ctrl-hub`.

use nozdormu_ctrl_pki::PkiError;
use nozdormu_ctrl_store::StoreError;
use nozdormu_proto::{NodeId, ProtoError, Revision};
use thiserror::Error;

/// Errors raised by [`WatchHub`](crate::WatchHub) and [`HubServer`](crate::HubServer).
#[derive(Debug, Error)]
pub enum HubError {
    /// Underlying control-plane store error.
    #[error(transparent)]
    Store(#[from] StoreError),

    /// Cluster PKI or mTLS identity error.
    #[error(transparent)]
    Pki(#[from] PkiError),

    /// Wire framing or serialization error.
    #[error(transparent)]
    Proto(#[from] ProtoError),

    /// TLS configuration or PEM parsing error.
    #[error("TLS error: {0}")]
    Tls(String),

    /// Network I/O error while binding or serving listeners.
    #[error("network I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[doc = "The local HTTP-01 responder rejected a proof."]
    #[error(transparent)]
    Proof(#[from] zilliax::Error),

    /// No edge nodes are currently connected to satisfy a challenge quorum.
    #[error("no connected edge nodes available for challenge `{challenge_id}`")]
    NoConnectedNodes {
        /// Challenge identifier that could not be dispatched.
        challenge_id: String,
    },

    /// Challenge ACK quorum was not satisfied before timeout.
    #[error(
        "challenge `{challenge_id}` ACK quorum not reached ({acked}/{required} ACKs within {timeout_ms}ms)"
    )]
    ChallengeAckTimeout {
        /// Challenge identifier.
        challenge_id: String,
        /// Number of successful ACKs received before timeout.
        acked: usize,
        /// Minimum number of ACKs required.
        required: usize,
        /// Timeout in milliseconds.
        timeout_ms: u64,
    },

    /// Edge nodes rejected the challenge so quorum can no longer be reached.
    #[error("challenge `{challenge_id}` rejected by edge node `{node_id}`: {reason}")]
    ChallengeRejected {
        /// Challenge identifier.
        challenge_id: String,
        /// Rejecting edge node identifier.
        node_id: NodeId,
        /// Failure reason reported by the edge node.
        reason: String,
    },

    /// Target edge node is not enrolled or not valid.
    #[error("invalid or unknown edge node `{0}`")]
    InvalidNode(NodeId),

    /// Sending the initial snapshot would roll back the node's persisted configuration.
    #[error("node revision {last_seen_rev} is ahead of the control plane ({current})")]
    RevisionAhead {
        /// Persisted revision in Hello.
        last_seen_rev: Revision,
        /// Current snapshot revision in the same domain.
        current: Revision,
    },

    /// Internal synchronization channel closed unexpectedly.
    #[error("internal WatchHub channel closed")]
    ChannelClosed,
}
