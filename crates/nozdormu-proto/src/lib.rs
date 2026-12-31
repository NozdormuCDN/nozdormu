#![forbid(unsafe_code)]
//! Shared domain models, edge-plane projections, enrollment DTOs, and `postcard` H2 framing
//! contracts for NozdormuCDN (`nozdormu-ctrl` and `nozdormu-edge`).

#[cfg(feature = "ctrl-api")]
pub mod ctrl_api;
pub mod dns;
pub mod domain;
pub mod edge;
pub mod framing;
pub mod hub;
pub mod ids;
pub mod mesh;
pub mod obs;
pub mod secret;
#[cfg(feature = "tls")]
pub mod tls;

pub use dns::{
    CtrlToDnsFrame, Dns01ChallengeLease, Dns01ChallengeOp, DnsClusterSnapshot,
    DnsClusterSnapshotV2, DnsConfigDeltaOp, DnsRecordConfig, DnsRecordData, DnsRevisionEvent,
    DnsToCtrlFrame, DnsZoneConfig, DnssecKeyMaterial, EdgeDnssecKeyMaterial, GeoOverrideRule,
    GslbEndpoint, GslbEndpointHealth, GslbHealthSnapshot, GslbPoolConfig, canonicalize_origin,
};
pub use domain::{
    ApiTokenDto, ApiTokenRole, CachePolicyConfig, CertSource, CertificateBundleDto,
    CertificateDelivery, CertificatePolicy, CompressionConfig, EdgeRuleAction, EdgeRuleConfig,
    HealthCheckConfig, IpAclConfig, JoinTokenInfo, LbPolicy, NodeRole, NodeStatusDto,
    PrefetchRequest, PurgeKind, PurgeMode, PurgeRequest, PurgeRule, RateLimitConfig, RateLimitKey,
    SiteConfig, SiteMetricsSummary, SiteWafBinding, TenantConfig, UpstreamEndpoint, UrlAuthConfig,
    UrlAuthMode, WafMode, WafProfileConfig,
};
pub use edge::{
    EdgeCertificateBundle, EdgeClusterSnapshot, EdgeClusterSnapshotV2, EdgeConfigDeltaOp,
    EdgeOriginMtls, EdgeRevisionEvent, EdgeSiteConfig, EdgeUpstreamPoolConfig, EdgeUrlAuthConfig,
};
pub use framing::{
    CAPACITY_WARN_PERCENT, DEFAULT_MAX_FRAME_BYTES, FRAME_HEADER_BYTES, MAX_AGENT_ENC_FILE_BYTES,
    MAX_DELTA_BATCH_WIRE_BYTES, MAX_HUB_WIRE_FRAME_BYTES, MAX_SNAPSHOT_ENC_OVERHEAD_BYTES,
    ProtoError, check_agent_enc_file_limit, check_delta_batch_wire_limit,
    check_full_snapshot_wire_limit, decode_frame, decode_frame_with_limit, encode_frame,
    encode_frame_into, encode_frame_with_limit, snapshot_enc_len_upper_bound, try_decode_frame,
    wire_frame_total_len,
};
pub use hub::{
    CAP_GATEWAY_V3, CertificateReceiptV1, ChallengeOp, CtrlToEdgeFrame, EdgeToCtrlFrame,
    EnrollRequest, EnrollResponse, NodeCsr,
};
pub use ids::{
    CertId, DnsRecordId, DnsZoneId, GslbPoolId, NodeId, Revision, SiteId, TenantId, UpstreamPoolId,
    WafProfileId,
};
pub use mesh::{
    CAP_MESH_GSLB_V1, CAP_MESH_ROUTE_V1, MeshEdgeEgressSummaryDto, MeshExecutionMode,
    MeshGslbHealthSnapshotV1, MeshGslbNodeHealthDto, MeshNodeTelemetryDto, MeshPeerEndpointDto,
    MeshRosterPayloadV1, MeshRouteColor,
};
pub use obs::{
    ObservationMetricSample, ObservationSessionRegistry, ObservationSessionSnapshot,
    current_open_fds,
};
pub use secret::{SealedBlob, SecretBytes, SecretText};
