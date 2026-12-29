//! Additive wire DTOs for cross-continent directional mesh routing (`nozdormu-mesh-te`) and
//! closed-loop `GSLB` health signaling.

use serde::{Deserialize, Serialize};

use crate::ids::{NodeId, UpstreamPoolId};
use crate::secret::SecretBytes;

/// Capability string advertised by edge nodes supporting directional mesh routing (`M1`–`M3`).
pub const CAP_MESH_ROUTE_V1: &str = "mesh-route-v1";
/// Capability string advertised by DNS nodes consuming mesh `GSLB` health snapshots.
pub const CAP_MESH_GSLB_V1: &str = "mesh-gslb-v1";

/// Operational mode for the directional mesh routing engine.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum MeshExecutionMode {
    /// Mesh probing and relay routing disabled.
    #[default]
    Off,
    /// Probes run and telemetry is reported; active traffic always uses direct paths.
    Observe,
    /// Counterfactual routes and estimated latency savings are computed; active traffic stays direct.
    Simulate,
    /// Computed optimal directed relay paths are enforced on live L7 and L4 traffic.
    Enforce,
}

impl MeshExecutionMode {
    /// Returns the canonical kebab-case name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::Observe => "observe",
            Self::Simulate => "simulate",
            Self::Enforce => "enforce",
        }
    }

    /// Returns `true` when probing/telemetry tasks should run.
    #[must_use]
    pub const fn is_active(self) -> bool {
        !matches!(self, Self::Off)
    }

    /// Returns `true` when live traffic should be steered onto relayed paths.
    #[must_use]
    pub const fn enforces_routes(self) -> bool {
        matches!(self, Self::Enforce)
    }
}

/// Directional traffic color controlling asymmetric path cost weights.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum MeshRouteColor {
    /// Response-heavy traffic (`GET`, `HEAD`, cache fill): weights reverse direction `0.85` / forward `0.15`.
    #[default]
    Download,
    /// Request-heavy traffic (`POST`, `PUT`, `PATCH`, `DELETE`): weights forward direction `0.85` / reverse `0.15`.
    Upload,
    /// Latency-sensitive bidirectional traffic (WebSocket, gRPC, L4 TCP/TLS/UDP) with disjoint standby.
    Interactive,
}

impl MeshRouteColor {
    /// Returns the canonical kebab-case identifier.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Download => "download",
            Self::Upload => "upload",
            Self::Interactive => "interactive",
        }
    }
}

/// Address descriptor for a participating mesh `PoP` node.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MeshPeerEndpointDto {
    /// Unique peer node identifier matching mTLS SAN.
    pub node_id: NodeId,
    /// Reachable UDP address (`ip:port` or `host:port`) for authenticated one-way probes and LSAs.
    pub probe_addr: String,
    /// Reachable UDP address (`ip:port` or `host:port`) for mTLS QUIC inter-PoP relay traffic.
    pub relay_addr: String,
    #[doc = "SHA-256 of the authorized relay leaf. Static peers may use the verified URI alone."]
    #[serde(default)]
    pub relay_fingerprint: Option<String>,
    /// Optional geographic region tag (e.g. `"ap-northeast"`, `"us-west"`, `"eu-central"`).
    #[serde(default)]
    pub region: Option<String>,
    /// Whether this node accepts transit relay traffic for other `PoPs`.
    #[serde(default = "default_true")]
    pub can_relay: bool,
}

#[doc = "Check the canonical lower-case SHA-256 representation used in mesh rosters."]
#[must_use]
pub fn valid_relay_fingerprint(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
}

const fn default_true() -> bool {
    true
}

/// Control-plane mesh roster and shared HMAC key seed pushed over mTLS `WatchHub`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MeshRosterPayloadV1 {
    /// Monotonically increasing roster generation.
    pub generation: u64,
    /// 32-byte cluster secret used with `HKDF-SHA256` to derive probe and LSA authentication keys.
    pub cluster_secret: SecretBytes,
    /// Active peer `PoP` endpoints participating in the mesh.
    pub peers: Vec<MeshPeerEndpointDto>,
    /// Desired operational mode (`off`, `observe`, `simulate`, `enforce`).
    pub mode: MeshExecutionMode,
    /// Maximum number of intermediate relay hops allowed (`0..=3`).
    pub max_relay_hops: u8,
}

/// Per-pool egress path summary reported by an edge node to the control plane.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MeshEdgeEgressSummaryDto {
    /// Target origin upstream pool identifier.
    pub pool_id: UpstreamPoolId,
    /// Whether the direct local leg from this node to the pool is healthy.
    pub direct_healthy: bool,
    /// Whether an unhealthy/severely degraded direct leg is currently rescued by a healthy relay path.
    pub relay_rescued: bool,
    /// Effective one-way/weighted origin cost in milliseconds along the active path.
    pub effective_cost_ms: u32,
    /// Estimated bottleneck bandwidth in kbps along the active path (`0` if unknown).
    pub bottleneck_bw_kbps: u32,
    /// Smoothed `windlord` `Q0.16` congestion probability (`0..=65535`) on egress.
    pub egress_cong_q16: u16,
    /// Ordered intermediate relay nodes on the active path (empty when direct).
    pub active_relay_path: Vec<NodeId>,
}

/// Periodic mesh telemetry report emitted by an edge node over `WatchHub`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MeshNodeTelemetryDto {
    /// Reporting edge node identifier.
    pub node_id: NodeId,
    /// Report timestamp in Unix milliseconds.
    pub timestamp_ms: u64,
    /// Advertised UDP probe/LSA address (`ip:port`), if bound.
    #[serde(default)]
    pub probe_addr: Option<String>,
    /// Advertised UDP QUIC relay address (`ip:port`), if bound.
    #[serde(default)]
    pub relay_addr: Option<String>,
    #[doc = "SHA-256 of the leaf loaded for both QUIC roles."]
    #[serde(default)]
    pub relay_fingerprint: Option<String>,
    /// Optional geographic region tag.
    #[serde(default)]
    pub region: Option<String>,
    /// Number of currently healthy peer probe adjacencies.
    pub active_peer_links: u32,
    /// Highest `windlord` `Q0.16` congestion probability observed across egress legs.
    pub max_egress_cong_q16: u16,
    /// Lowest non-zero bottleneck bandwidth across active egress legs (`0` if unknown).
    pub min_bottleneck_bw_kbps: u32,
    /// `true` when neither direct nor relayed egress paths are healthy for this node.
    pub all_egress_isolated: bool,
    /// Per-pool egress summaries.
    pub pools: Vec<MeshEdgeEgressSummaryDto>,
}

/// Condensed mesh health entry consumed by `nozdormu-dns-gslb`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MeshGslbNodeHealthDto {
    /// Edge node identifier.
    pub node_id: NodeId,
    /// `true` when the node remains serviceable via healthy inter-PoP relays despite direct degradation.
    pub relay_rescued: bool,
    /// `true` when all direct and relayed egress paths are unhealthy (drain traffic to sibling `PoPs`).
    pub all_egress_isolated: bool,
    /// Effective origin latency cost in milliseconds to add to GSLB tie-breaking.
    pub effective_origin_cost_ms: u32,
    /// Effective bottleneck bandwidth in kbps (`0` if unknown).
    pub bottleneck_bw_kbps: u32,
    /// Smoothed egress `windlord` `Q0.16` congestion probability (`0..=65535`).
    pub egress_cong_q16: u16,
}

/// Aggregated mesh health snapshot pushed from `nozdormu-ctrl` to authoritative DNS nodes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MeshGslbHealthSnapshotV1 {
    /// Snapshot generation timestamp in Unix milliseconds.
    pub timestamp_ms: u64,
    /// Per-node mesh egress health summaries.
    pub nodes: Vec<MeshGslbNodeHealthDto>,
}
