#![forbid(unsafe_code)]
//! Kubernetes Gateway API v1.2+ translator, `ReferenceGrant` enforcer, `KubeSecretLersStore`, and
//! embedded K8s configuration provider (`--mode kubernetes`) for `nozdormu-edge`.

mod error;
mod https;
mod kube_secret_store;
mod models;
mod policies;
mod provider;
mod reference_grant;
mod translator;

pub use error::K8sGatewayError;
pub use kube_secret_store::{KubeSecretLersStore, MANAGED_BY_ANNOTATION, MANAGED_BY_LERS};
pub use models::{
    AllowedRoutes, BackendObjectReference, BackendPolicyTargetRef, BackendTlsPolicy,
    BackendTlsPolicySpec, BackendTlsValidation, CONTROLLER_NAME, CachePolicySpec,
    ClientMtlsPolicySpec, CompressionPolicySpec, ConfigMap, EndpointConditions, EndpointPort,
    EndpointSlice, Gateway, GatewayClass, GatewayClassSpec, GatewaySpec, GatewayTlsConfig,
    GrpcMethodMatch, GrpcRoute, GrpcRouteMatch, GrpcRouteRule, GrpcRouteSpec, HttpRoute,
    HttpRouteFilter, HttpRouteMatch, HttpRouteRule, HttpRouteSpec, HttpRouteTimeouts,
    IpAclPolicySpec, KubeCorsFilter, KubeEndpoint, KubeFraction, KubeHeaderFilter, KubeHeaderPair,
    KubeHttpRouteRetry, KubeKeyValueMatch, KubeListener, KubeNamespace, KubePathMatch,
    KubePathModifier, KubeRequestMirror, KubeRequestRedirect, KubeUrlRewrite, L4KubeRouteRule,
    L4KubeRouteSpec, LabelSelector, LabelSelectorRequirement, MeshPeerCrdSpec, MeshPolicySpec,
    NozdormuCachePolicy, NozdormuMeshPolicy, NozdormuShieldPolicy, NozdormuTrafficPolicy,
    NozdormuWafPolicy, ParentReference, PolicyTargetRef, RateLimitPolicySpec, ReferenceGrant,
    ReferenceGrantFrom, ReferenceGrantSpec, ReferenceGrantTo, RetryPolicySpec, RouteGroupKind,
    RouteNamespaces, Secret, SecretObjectReference, Service, ServicePort, ServiceSpec,
    ShieldPolicySpec, TcpRoute, TlsRoute, TrafficPolicySpec, UdpRoute, WafPolicySpec,
};
pub use provider::{KubeEmbeddedProvider, KubeProviderConfig, KubeProviderHandle};
pub use reference_grant::ReferenceGrantIndex;
pub use translator::{
    ClusterSnapshotInput, DesiredGatewayService, GatewayTranslator, MANAGED_BY_LABEL,
    MANAGED_BY_VALUE, MANAGED_GW_NAME_LABEL, MANAGED_GW_NAMESPACE_LABEL, ResourceStatusUpdate,
    TranslationOutput, TranslatorConfig, parse_k8s_duration_ms,
};
