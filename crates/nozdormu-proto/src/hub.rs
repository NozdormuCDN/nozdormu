//! Node enrollment DTOs and bidirectional HTTP/2 `WatchHub` stream frames.

use std::fmt;

use serde::{Deserialize, Serialize};

use crate::domain::SiteMetricsSummary;
use crate::edge::{EdgeClusterSnapshot, EdgeClusterSnapshotV2, EdgeRevisionEvent};
use crate::ids::{NodeId, Revision};
use crate::mesh::{MeshNodeTelemetryDto, MeshRosterPayloadV1};
use crate::secret::SecretText;

#[doc = "Proof of possession for one node credential generation."]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NodeCsr {
    #[doc = "Authorized URI principal."]
    pub node_id: NodeId,
    #[doc = "Requested WatchHub stream."]
    pub role: crate::NodeRole,
    #[doc = "Stable request identifier preserved across retries."]
    pub operation: String,
    #[doc = "Signed PKCS#10 request for the authorized node profile."]
    pub csr_pem: String,
}

impl NodeCsr {
    #[doc = "Authenticated WatchHub client renewal endpoint."]
    pub const ROTATE_PATH: &str = "/hub/v1/rotate";
    #[doc = "Authenticated Edge peer enrollment and renewal endpoint."]
    pub const MESH_PATH: &str = "/hub/v1/mesh";
}

#[doc = "The initial request authenticated by a single-use token."]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EnrollRequest {
    #[doc = "Key proof and registration scope."]
    pub request: NodeCsr,
    #[doc = "Token issued for this role and optional node identifier."]
    pub join_token: SecretText,
}

impl EnrollRequest {
    #[doc = "Bootstrap endpoint for token-bound requests."]
    pub const PATH: &str = "/hub/v1/enroll";
}

#[doc = "Public material returned by enrollment and authenticated renewal."]
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EnrollResponse {
    #[doc = "Operation signed by the issuer."]
    pub operation: String,
    #[doc = "Current cluster trust bundle."]
    pub cluster_ca_pem: String,
    #[doc = "Signed leaf and issuer chain for this agent."]
    pub node_cert_pem: String,
    #[doc = "Leaf expiration in Unix seconds."]
    pub not_after_unix: i64,
}

impl fmt::Debug for EnrollResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EnrollResponse")
            .field("operation", &self.operation)
            .field("not_after_unix", &self.not_after_unix)
            .finish_non_exhaustive()
    }
}

/// Distributed ACME challenge command operation dispatched to edge nodes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ChallengeOp {
    /// Present an HTTP-01 challenge token and key authorization on edge listeners.
    UpsertHttp01 {
        /// Subject identifier (domain or IP string).
        subject: String,
        /// ACME challenge token.
        token: String,
        /// ACME key authorization (`<token>.<thumbprint>`).
        key_authorization: String,
        /// Lease time-to-live in seconds.
        ttl_secs: u64,
    },
    /// Present a TLS-ALPN-01 challenge certificate (`acme-tls/1`) on edge listeners.
    UpsertTlsAlpn01 {
        /// Subject identifier (domain or IP string).
        subject: String,
        /// ACME challenge token.
        token: String,
        /// ACME key authorization (`<token>.<thumbprint>`).
        key_authorization: String,
        /// Lease time-to-live in seconds.
        ttl_secs: u64,
    },
    /// Withdraw an active ACME challenge lease.
    Remove {
        /// Challenge identifier to remove.
        challenge_id: String,
    },
}

/// Capability string advertised by edge nodes able to consume V3 Gateway API IR frames.
pub const CAP_GATEWAY_V3: &str = "gateway-v3";

/// Frames sent from the control plane (`WatchHub`) to an edge node over HTTP/2.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum CtrlToEdgeFrame {
    /// Full consistent configuration snapshot (used on initial sync or compacted log catch-up).
    FullSnapshot(EdgeClusterSnapshot),
    /// Ordered batch of incremental delta events advancing `from_rev` to `to_rev`.
    DeltaBatch {
        /// Revision immediately preceding the first event in `events`.
        from_rev: Revision,
        /// Revision reached after applying the last event in `events`.
        to_rev: Revision,
        /// Ordered incremental configuration mutations.
        events: Vec<EdgeRevisionEvent>,
    },
    /// Distributed ACME challenge lease command.
    ChallengeCommand {
        /// Unique challenge identifier correlated with [`EdgeToCtrlFrame::ChallengeAck`].
        challenge_id: String,
        /// Challenge operation to apply or remove.
        op: ChallengeOp,
    },
    #[doc = "Start a client-owned CSR rotation over the authenticated connection."]
    RenewNodeCert,
    /// Keepalive pong matching a client [`EdgeToCtrlFrame::Ping`].
    Pong(u64),
    /// Epoch-aware full configuration snapshot (only emitted after `migration_committed`).
    FullSnapshotV2(EdgeClusterSnapshotV2),
    /// Epoch-aware incremental delta batch (only emitted after `migration_committed`).
    DeltaBatchV2 {
        /// Revision immediately preceding the first event in `events`.
        from_rev: Revision,
        /// Revision reached after applying the last event in `events`.
        to_rev: Revision,
        /// Ordered incremental configuration mutations.
        events: Vec<EdgeRevisionEvent>,
        /// Active control-plane cache epoch.
        cache_epoch: u64,
        /// Earliest valid non-compacted cache epoch.
        earliest_valid_cache_epoch: u64,
    },
    /// Control-plane epoch & migration gate state notification (only emitted after `migration_committed`).
    CacheEpochUpdate {
        /// Current control-plane cache epoch.
        cache_epoch: u64,
        /// Earliest valid non-compacted cache epoch.
        earliest_valid_cache_epoch: u64,
        /// Whether `D3` `migration_committed` has been lifted.
        migration_committed: bool,
    },
    /// Additive V3 Gateway API IR full snapshot (only sent to nodes advertising `CAP_GATEWAY_V3`).
    GatewaySnapshotV3 {
        /// Monotonic snapshot generation.
        generation: u64,
        /// Monotonic snapshot revision.
        revision: u64,
        /// UTF-8 JSON payload encoding a `GatewaySnapshot`.
        payload_json: Vec<u8>,
    },
    /// Additive V3 fast endpoint delta (only sent to nodes advertising `CAP_GATEWAY_V3`).
    EndpointDeltaV3 {
        /// Monotonic delta revision.
        revision: u64,
        /// UTF-8 JSON payload encoding an `EndpointDelta`.
        payload_json: Vec<u8>,
    },
    /// Additive V1 directional mesh roster and probe/LSA key seed (only sent to nodes advertising `CAP_MESH_ROUTE_V1`).
    MeshRosterV1(MeshRosterPayloadV1),
}

/// Frames sent from an edge node to the control plane (`WatchHub`) over HTTP/2.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum EdgeToCtrlFrame {
    /// Initial handshake frame sent after opening the mTLS H2 stream.
    Hello {
        /// Authenticated node identifier (verified against peer mTLS SAN).
        node_id: NodeId,
        /// Latest configuration revision persisted on the edge node.
        last_seen_rev: Revision,
        /// Edge feature capabilities (e.g. `["h3", "waf", "l2-cache"]`).
        capabilities: Vec<String>,
    },
    /// Acknowledgement of a [`CtrlToEdgeFrame::ChallengeCommand`].
    ChallengeAck {
        /// Challenge identifier from the corresponding command.
        challenge_id: String,
        /// Whether the challenge lease was applied or removed successfully.
        ok: bool,
        /// Optional failure reason when `ok` is `false`.
        error: Option<String>,
    },
    /// Periodic liveness and status heartbeat.
    Heartbeat {
        /// Node identifier.
        node_id: NodeId,
        /// Latest configuration revision applied in the edge data plane.
        applied_rev: Revision,
        /// Edge process uptime in seconds.
        uptime_secs: u64,
        /// Current active client connection count.
        active_conns: u64,
    },
    /// Periodic per-site traffic, cache, and security counter rollup.
    MetricsAggregate {
        /// Node identifier.
        node_id: NodeId,
        /// Aggregation window duration in seconds.
        window_secs: u64,
        /// Per-site metric summaries.
        sites: Vec<SiteMetricsSummary>,
    },
    /// Batch of OCSF `class_uid: 4002` JSON audit events emitted by the edge WAF.
    WafAuditBatch {
        /// Node identifier.
        node_id: NodeId,
        /// Serialized OCSF JSON event payloads.
        ocsf_events: Vec<Vec<u8>>,
    },
    /// Keepalive ping sent to the control plane.
    Ping(u64),
    /// Confirmation that the edge node advanced its active `cache_epoch` (post-`migration_committed`).
    CacheEpochAck {
        /// Node identifier.
        node_id: NodeId,
        /// Confirmed active `cache_epoch`.
        cache_epoch: u64,
        /// Applied configuration revision at acknowledgement time.
        applied_rev: Revision,
    },
    /// Periodic directional mesh egress telemetry emitted by nodes advertising `CAP_MESH_ROUTE_V1`.
    MeshTelemetryReportV1(MeshNodeTelemetryDto),
    #[doc = "Verified incoming or outgoing certificate deployment on the authenticated Edge."]
    CertificateReceiptV1(CertificateReceiptV1),
}

#[doc = "Evidence from a new TLS connection after the referenced revision was applied."]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CertificateReceiptV1 {
    #[doc = "Site or origin binding identifier."]
    pub id: crate::CertId,
    #[doc = "Applied Edge revision."]
    pub revision: Revision,
    #[doc = "Issuer operation being deployed."]
    pub operation: String,
    #[doc = "Target-set generation."]
    pub deployment: u64,
    #[doc = "SHA-256 of the deployed leaf DER."]
    pub fingerprint: String,
    #[doc = "Listener or authenticated origin reached by the verification connection."]
    pub listener: std::net::SocketAddr,
    #[doc = "Negotiated application protocol."]
    pub protocol: String,
}
