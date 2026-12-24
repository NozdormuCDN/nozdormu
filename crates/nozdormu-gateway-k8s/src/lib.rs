#![forbid(unsafe_code)]
//! Kubernetes Gateway API v1.2+ translator, `ReferenceGrant` enforcer, `KubeSecretLersStore`, and
//! embedded K8s configuration provider (`--mode kubernetes`) for `nozdormu-edge`.

mod error;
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
    IpAclPolicySpec, KubeCorsFilter, KubeEndpoint, KubeHeaderFilter, KubeHeaderPair,
    KubeKeyValueMatch, KubeListener, KubePathMatch, KubePathModifier, KubeRequestMirror,
    KubeRequestRedirect, KubeUrlRewrite, L4KubeRouteRule, L4KubeRouteSpec, NozdormuCachePolicy,
    NozdormuShieldPolicy, NozdormuTrafficPolicy, NozdormuWafPolicy, ParentReference,
    PolicyTargetRef, RateLimitPolicySpec, ReferenceGrant, ReferenceGrantFrom, ReferenceGrantSpec,
    ReferenceGrantTo, RetryPolicySpec, RouteNamespaces, Secret, SecretObjectReference, Service,
    ServicePort, ServiceSpec, ShieldPolicySpec, TcpRoute, TlsRoute, TrafficPolicySpec, UdpRoute,
    WafPolicySpec,
};
pub use provider::{KubeEmbeddedProvider, KubeProviderConfig, KubeProviderHandle};
pub use reference_grant::ReferenceGrantIndex;
pub use translator::{
    ClusterSnapshotInput, GatewayTranslator, ResourceStatusUpdate, TranslationOutput,
    TranslatorConfig, parse_k8s_duration_ms,
};
