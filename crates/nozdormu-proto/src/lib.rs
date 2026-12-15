#![forbid(unsafe_code)]
//! Shared domain models, edge-plane projections, enrollment DTOs, and `postcard` H2 framing
//! contracts for NozdormuCDN (`nozdormu-ctrl` and `nozdormu-edge`).

pub mod dns;
pub mod domain;
pub mod edge;
pub mod framing;
pub mod hub;
pub mod ids;
pub mod secret;
#[cfg(feature = "tls")]
pub mod tls;

pub use dns::{
    CtrlToDnsFrame, Dns01ChallengeLease, Dns01ChallengeOp, DnsClusterSnapshot, DnsConfigDeltaOp,
    DnsRecordConfig, DnsRecordData, DnsRevisionEvent, DnsToCtrlFrame, DnsZoneConfig,
    DnssecKeyMaterial, EdgeDnssecKeyMaterial, GeoOverrideRule, GslbEndpoint, GslbEndpointHealth,
    GslbHealthSnapshot, GslbPoolConfig, canonicalize_origin,
};
pub use domain::{
    ApiTokenDto, ApiTokenRole, CachePolicyConfig, CertSource, CertificateBundleDto,
    CompressionConfig, EdgeRuleAction, EdgeRuleConfig, EncryptedOriginMtls, HealthCheckConfig,
    IpAclConfig, JoinTokenInfo, LbPolicy, NodeStatusDto, PrefetchRequest, PurgeKind, PurgeMode,
    PurgeRequest, PurgeRule, RateLimitConfig, RateLimitKey, SiteConfig, SiteMetricsSummary,
    SiteWafBinding, TenantConfig, UpstreamEndpoint, UpstreamPoolConfig, UrlAuthConfig, UrlAuthMode,
    WafMode, WafProfileConfig,
};
pub use edge::{
    EdgeCertificateBundle, EdgeClusterSnapshot, EdgeConfigDeltaOp, EdgeOriginMtls,
    EdgeRevisionEvent, EdgeSiteConfig, EdgeUpstreamPoolConfig, EdgeUrlAuthConfig,
};
pub use framing::{
    DEFAULT_MAX_FRAME_BYTES, FRAME_HEADER_BYTES, ProtoError, decode_frame, decode_frame_with_limit,
    encode_frame, encode_frame_into, encode_frame_with_limit, try_decode_frame,
};
pub use hub::{ChallengeOp, CtrlToEdgeFrame, EdgeToCtrlFrame, EnrollRequest, EnrollResponse};
pub use ids::{
    CertId, DnsRecordId, DnsZoneId, GslbPoolId, NodeId, Revision, SiteId, TenantId, UpstreamPoolId,
    WafProfileId,
};
pub use secret::{SealedBlob, SecretBytes, SecretText};
