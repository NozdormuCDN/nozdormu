#![forbid(unsafe_code)]
//! Userspace cross-continent directional mesh routing for NozdormuCDN.
//!
//! Combines PTP-free baseline-anchored one-way latency attribution, `DataLiveness` false-failover
//! suppression, `aws-lc-rs`-authenticated UDP probes and P2P LSA flooding, three-color bounded-hop
//! CSPF (`Download`, `Upload`, `Interactive`) with `windlord` `Q0.16` early congestion weighting,
//! and anti-herding `splitmix64` hysteresis.

pub mod clock_gauge;
pub mod crypto;
pub mod cspf;
pub mod error;
pub mod liveness;
pub mod probe_lsa;
pub mod relay_quic;

pub use clock_gauge::{
    BaselineWindow, ClusterGaugeSolver, DirectedGaugeObservation, DirectedLinkEstimate,
};
pub use crypto::{derive_lsa_origin_key, derive_pair_probe_key, sign_hmac_128, verify_hmac_128};
pub use cspf::{
    CompiledMeshRouteTable, ComputedRoute, CspfSolver, DEFAULT_MAX_RELAY_HOPS, DirectedPeerEdge,
    HARD_MAX_RELAY_HOPS, MeshTopologySnapshot, OriginLegEdge, confirm_jitter_bit, splitmix64,
};
pub use error::MeshError;
pub use liveness::{DataLivenessTracker, LivenessVerdict};
pub use probe_lsa::{
    DecodedMeshFrame, DirectedPeerEdgeV1, FRAME_KIND_LSA, FRAME_KIND_PROBE, FRAME_MAGIC,
    MeshEngineState, MeshProbeHandle, OriginLegEdgeV1, OriginLegsCallback, PROBE_INTERVAL_FAST,
    PROBE_INTERVAL_QUIET, PeerProbeState, PeerRxBytesCallback, PopLsaV1, ProbeFrameV1,
    ReplayWindow, decode_and_verify_frame, encode_signed_lsa, encode_signed_probe,
    spawn_mesh_probe_runtime,
};
pub use relay_quic::{
    L7RelayRequestHeaderV1, L7RelayResponseHeaderV1, MESH_ALPN, MeshQuicRelay, MeshRelayTlsConfig,
    STREAM_KIND_L4_TCP, STREAM_KIND_L4_UDP, STREAM_KIND_L7,
};
