//! Typed Kubernetes Gateway API v1.2+ and core networking resource models.

use std::collections::BTreeMap;

use nozdormu_k8s_client::{KubeResource, ObjectMeta};
use serde::{Deserialize, Deserializer, Serialize};

fn null_as_default<'de, D, T>(deserializer: D) -> Result<T, D::Error>
where
    D: Deserializer<'de>,
    T: Default + Deserialize<'de>,
{
    Ok(Option::<T>::deserialize(deserializer)?.unwrap_or_default())
}

/// Canonical Gateway API controller identity claimed by `nozdormu-edge`.
pub const CONTROLLER_NAME: &str = "gateway.nozdormu.io/controller";

/// Gateway API `gateway.networking.k8s.io/v1` `GatewayClass`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GatewayClass {
    /// Object metadata.
    #[serde(default)]
    pub metadata: ObjectMeta,
    /// Spec.
    #[serde(default)]
    pub spec: GatewayClassSpec,
    /// Current status (used to preserve foreign conditions and `lastTransitionTime`).
    #[serde(default)]
    pub status: Option<serde_json::Value>,
}

/// `GatewayClassSpec`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GatewayClassSpec {
    /// Controller identifier string.
    #[serde(default)]
    pub controller_name: String,
}

impl KubeResource for GatewayClass {
    fn meta(&self) -> &ObjectMeta {
        &self.metadata
    }
}

/// Gateway API `gateway.networking.k8s.io/v1` `Gateway`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Gateway {
    /// Object metadata.
    #[serde(default)]
    pub metadata: ObjectMeta,
    /// Spec.
    #[serde(default)]
    pub spec: GatewaySpec,
    /// Current status (used to preserve foreign conditions and `lastTransitionTime`).
    #[serde(default)]
    pub status: Option<serde_json::Value>,
}

/// `GatewaySpec`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GatewaySpec {
    /// Name of the owning `GatewayClass`.
    #[serde(default)]
    pub gateway_class_name: String,
    /// Listener list.
    #[serde(default, deserialize_with = "null_as_default")]
    pub listeners: Vec<KubeListener>,
}

/// `Gateway.spec.listeners[]`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct KubeListener {
    /// Listener name.
    pub name: String,
    /// Optional hostname constraint.
    #[serde(default)]
    pub hostname: Option<String>,
    /// Bind port.
    pub port: u16,
    /// Protocol (`HTTP`, `HTTPS`, `TLS`, `TCP`, `UDP`).
    pub protocol: String,
    /// Optional TLS settings.
    #[serde(default)]
    pub tls: Option<GatewayTlsConfig>,
    /// Optional `allowedRoutes`.
    #[serde(default)]
    pub allowed_routes: Option<AllowedRoutes>,
}

/// `GatewayTlsConfig`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GatewayTlsConfig {
    /// `"Terminate"` or `"Passthrough"`.
    #[serde(default)]
    pub mode: Option<String>,
    /// Referenced TLS `Secret` objects.
    #[serde(default, deserialize_with = "null_as_default")]
    pub certificate_refs: Vec<SecretObjectReference>,
}

/// Reference to a Kubernetes `Secret`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SecretObjectReference {
    /// API group (default `""` core).
    #[serde(default)]
    pub group: Option<String>,
    /// Kind (default `"Secret"`).
    #[serde(default)]
    pub kind: Option<String>,
    /// Secret name.
    pub name: String,
    /// Optional namespace override.
    #[serde(default)]
    pub namespace: Option<String>,
}

/// `AllowedRoutes` restriction on a `Gateway` listener.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AllowedRoutes {
    /// Namespace selection rule.
    #[serde(default)]
    pub namespaces: Option<RouteNamespaces>,
    /// Allowed route kinds on this listener.
    #[serde(default, deserialize_with = "null_as_default")]
    pub kinds: Vec<RouteGroupKind>,
}

/// `RouteGroupKind` entry inside `AllowedRoutes.kinds`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RouteGroupKind {
    /// API group (default `"gateway.networking.k8s.io"`).
    #[serde(default)]
    pub group: Option<String>,
    /// Route kind name (e.g. `"HTTPRoute"`, `"GRPCRoute"`, `"TLSRoute"`).
    pub kind: String,
}

/// `RouteNamespaces`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RouteNamespaces {
    /// `"All"`, `"Same"`, or `"Selector"`.
    #[serde(default)]
    pub from: Option<String>,
    /// Label selector used when `from == "Selector"`.
    #[serde(default)]
    pub selector: Option<LabelSelector>,
}

/// Kubernetes `meta/v1` `LabelSelector`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LabelSelector {
    /// Equality label pairs (`key = value`).
    #[serde(default, deserialize_with = "null_as_default")]
    pub match_labels: BTreeMap<String, String>,
    /// Set-based label requirements.
    #[serde(default, deserialize_with = "null_as_default")]
    pub match_expressions: Vec<LabelSelectorRequirement>,
}

/// Kubernetes `meta/v1` `LabelSelectorRequirement`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LabelSelectorRequirement {
    /// Label key.
    pub key: String,
    /// Operator: `"In"`, `"NotIn"`, `"Exists"`, or `"DoesNotExist"`.
    pub operator: String,
    /// Values list for `"In"` / `"NotIn"`.
    #[serde(default, deserialize_with = "null_as_default")]
    pub values: Vec<String>,
}

/// Core `v1` `Namespace` resource (used for `allowedRoutes.namespaces.selector`).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct KubeNamespace {
    /// Object metadata (carries namespace labels).
    #[serde(default)]
    pub metadata: ObjectMeta,
}

impl KubeResource for KubeNamespace {
    fn meta(&self) -> &ObjectMeta {
        &self.metadata
    }
}

impl KubeResource for Gateway {
    fn meta(&self) -> &ObjectMeta {
        &self.metadata
    }
}

/// Reference to a parent `Gateway`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ParentReference {
    /// Group (default `"gateway.networking.k8s.io"`).
    #[serde(default)]
    pub group: Option<String>,
    /// Kind (default `"Gateway"`).
    #[serde(default)]
    pub kind: Option<String>,
    /// Parent namespace override.
    #[serde(default)]
    pub namespace: Option<String>,
    /// Parent name.
    pub name: String,
    /// Optional listener section name.
    #[serde(default)]
    pub section_name: Option<String>,
    /// Optional listener port.
    #[serde(default)]
    pub port: Option<u16>,
}

/// Reference to a backend `Service`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BackendObjectReference {
    /// Group (default `""`).
    #[serde(default)]
    pub group: Option<String>,
    /// Kind (default `"Service"`).
    #[serde(default)]
    pub kind: Option<String>,
    /// Backend name.
    pub name: String,
    /// Backend namespace override.
    #[serde(default)]
    pub namespace: Option<String>,
    /// Target port.
    #[serde(default)]
    pub port: Option<u16>,
    /// Relative weight (default `1`).
    #[serde(default)]
    pub weight: Option<u32>,
    /// Optional backend-level filters (HTTP).
    #[serde(default)]
    pub filters: Vec<HttpRouteFilter>,
}

/// Gateway API `HTTPRoute`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HttpRoute {
    /// Object metadata.
    #[serde(default)]
    pub metadata: ObjectMeta,
    /// Spec.
    #[serde(default)]
    pub spec: HttpRouteSpec,
    /// Current status (used to preserve foreign controller entries and `lastTransitionTime`).
    #[serde(default)]
    pub status: Option<serde_json::Value>,
}

/// `HttpRouteSpec`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HttpRouteSpec {
    /// Parent gateways.
    #[serde(default, deserialize_with = "null_as_default")]
    pub parent_refs: Vec<ParentReference>,
    /// Hostnames.
    #[serde(default, deserialize_with = "null_as_default")]
    pub hostnames: Vec<String>,
    /// Routing rules.
    #[serde(default, deserialize_with = "null_as_default")]
    pub rules: Vec<HttpRouteRule>,
}

/// `HttpRouteRule`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HttpRouteRule {
    /// Optional rule name.
    #[serde(default)]
    pub name: Option<String>,
    /// Match predicates.
    #[serde(default, deserialize_with = "null_as_default")]
    pub matches: Vec<HttpRouteMatch>,
    /// Filters.
    #[serde(default, deserialize_with = "null_as_default")]
    pub filters: Vec<HttpRouteFilter>,
    /// Backend refs.
    #[serde(default, deserialize_with = "null_as_default")]
    pub backend_refs: Vec<BackendObjectReference>,
    /// Optional timeouts.
    #[serde(default)]
    pub timeouts: Option<HttpRouteTimeouts>,
    /// Optional retry configuration.
    #[serde(default)]
    pub retry: Option<KubeHttpRouteRetry>,
}

/// `KubeHttpRouteRetry` (`HTTPRoute.spec.rules[].retry`).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct KubeHttpRouteRetry {
    /// HTTP status codes triggering retry.
    #[serde(default, deserialize_with = "null_as_default")]
    pub codes: Vec<u16>,
    /// Maximum number of attempts.
    #[serde(default)]
    pub attempts: Option<u32>,
    /// Minimum backoff duration string between retries.
    #[serde(default)]
    pub backoff: Option<String>,
}

/// `HttpRouteMatch`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HttpRouteMatch {
    /// Path match.
    #[serde(default)]
    pub path: Option<KubePathMatch>,
    /// Header matches.
    #[serde(default)]
    pub headers: Vec<KubeKeyValueMatch>,
    /// Query param matches.
    #[serde(default)]
    pub query_params: Vec<KubeKeyValueMatch>,
    /// Method match.
    #[serde(default)]
    pub method: Option<String>,
}

/// `KubePathMatch`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct KubePathMatch {
    /// `"Exact"`, `"PathPrefix"`, or `"RegularExpression"`.
    #[serde(rename = "type", default)]
    pub match_type: Option<String>,
    /// Path value.
    #[serde(default)]
    pub value: Option<String>,
}

/// Header or query parameter match.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct KubeKeyValueMatch {
    /// `"Exact"` or `"RegularExpression"`.
    #[serde(rename = "type", default)]
    pub match_type: Option<String>,
    /// Header or query param name.
    pub name: String,
    /// Expected value or regex.
    pub value: String,
}

/// `HttpRouteFilter`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HttpRouteFilter {
    /// Filter type name.
    #[serde(rename = "type")]
    pub filter_type: String,
    /// `RequestHeaderModifier`.
    #[serde(default)]
    pub request_header_modifier: Option<KubeHeaderFilter>,
    /// `ResponseHeaderModifier`.
    #[serde(default)]
    pub response_header_modifier: Option<KubeHeaderFilter>,
    /// `URLRewrite`.
    #[serde(default)]
    pub url_rewrite: Option<KubeUrlRewrite>,
    /// `RequestRedirect`.
    #[serde(default)]
    pub request_redirect: Option<KubeRequestRedirect>,
    /// `RequestMirror`.
    #[serde(default)]
    pub request_mirror: Option<KubeRequestMirror>,
    /// `CORS`.
    #[serde(default)]
    pub cors: Option<KubeCorsFilter>,
}

/// `KubeHeaderFilter`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct KubeHeaderFilter {
    /// Headers to set.
    #[serde(default)]
    pub set: Vec<KubeHeaderPair>,
    /// Headers to add.
    #[serde(default)]
    pub add: Vec<KubeHeaderPair>,
    /// Header names to remove.
    #[serde(default)]
    pub remove: Vec<String>,
}

/// Single `(name, value)` header pair.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct KubeHeaderPair {
    /// Name.
    pub name: String,
    /// Value.
    pub value: String,
}

/// `KubeUrlRewrite`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct KubeUrlRewrite {
    /// Replacement hostname.
    #[serde(default)]
    pub hostname: Option<String>,
    /// Replacement path modifier.
    #[serde(default)]
    pub path: Option<KubePathModifier>,
}

/// `KubeRequestRedirect`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct KubeRequestRedirect {
    /// Scheme (`http` / `https`).
    #[serde(default)]
    pub scheme: Option<String>,
    /// Hostname.
    #[serde(default)]
    pub hostname: Option<String>,
    /// Path modifier.
    #[serde(default)]
    pub path: Option<KubePathModifier>,
    /// Port.
    #[serde(default)]
    pub port: Option<u16>,
    /// Status code.
    #[serde(default)]
    pub status_code: Option<u16>,
}

/// `KubePathModifier`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct KubePathModifier {
    /// `"ReplaceFullPath"` or `"ReplacePrefixMatch"`.
    #[serde(rename = "type")]
    pub modifier_type: String,
    /// Full replacement path.
    #[serde(default)]
    pub replace_full_path: Option<String>,
    /// Prefix replacement path.
    #[serde(default)]
    pub replace_prefix_match: Option<String>,
}

/// `KubeFraction` (`numerator / denominator`).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct KubeFraction {
    /// Numerator.
    pub numerator: u32,
    /// Denominator (defaults to `100` in Gateway API).
    #[serde(default)]
    pub denominator: Option<u32>,
}

/// `KubeRequestMirror`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct KubeRequestMirror {
    /// Target backend reference.
    pub backend_ref: BackendObjectReference,
    /// Optional percent (`0..=100`).
    #[serde(default)]
    pub percent: Option<u32>,
    /// Optional fraction (`numerator / denominator`).
    #[serde(default)]
    pub fraction: Option<KubeFraction>,
}

/// `KubeCorsFilter`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct KubeCorsFilter {
    /// Allowed origins.
    #[serde(default)]
    pub allow_origins: Vec<String>,
    /// Allowed methods.
    #[serde(default)]
    pub allow_methods: Vec<String>,
    /// Allowed headers.
    #[serde(default)]
    pub allow_headers: Vec<String>,
    /// Exposed headers.
    #[serde(default)]
    pub expose_headers: Vec<String>,
    /// Allow credentials.
    #[serde(default)]
    pub allow_credentials: Option<bool>,
    /// Max age seconds.
    #[serde(default)]
    pub max_age: Option<u64>,
}

/// `HttpRouteTimeouts`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HttpRouteTimeouts {
    /// Overall request duration string (e.g. `"5s"`, `"250ms"`).
    #[serde(default)]
    pub request: Option<String>,
    /// Backend attempt duration string.
    #[serde(default)]
    pub backend_request: Option<String>,
}

impl KubeResource for HttpRoute {
    fn meta(&self) -> &ObjectMeta {
        &self.metadata
    }
}

/// Gateway API `GRPCRoute`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GrpcRoute {
    /// Object metadata.
    #[serde(default)]
    pub metadata: ObjectMeta,
    /// Spec.
    #[serde(default)]
    pub spec: GrpcRouteSpec,
    /// Current status (used to preserve foreign controller entries and `lastTransitionTime`).
    #[serde(default)]
    pub status: Option<serde_json::Value>,
}

/// `GrpcRouteSpec`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GrpcRouteSpec {
    /// Parent gateways.
    #[serde(default)]
    pub parent_refs: Vec<ParentReference>,
    /// Hostnames.
    #[serde(default)]
    pub hostnames: Vec<String>,
    /// Rules.
    #[serde(default)]
    pub rules: Vec<GrpcRouteRule>,
}

/// `GrpcRouteRule`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GrpcRouteRule {
    /// Optional rule name.
    #[serde(default)]
    pub name: Option<String>,
    /// Matches.
    #[serde(default)]
    pub matches: Vec<GrpcRouteMatch>,
    /// Filters.
    #[serde(default)]
    pub filters: Vec<HttpRouteFilter>,
    /// Backend refs.
    #[serde(default)]
    pub backend_refs: Vec<BackendObjectReference>,
}

/// `GrpcRouteMatch`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GrpcRouteMatch {
    /// Optional gRPC method match.
    #[serde(default)]
    pub method: Option<GrpcMethodMatch>,
    /// Header matches.
    #[serde(default)]
    pub headers: Vec<KubeKeyValueMatch>,
}

/// `GrpcMethodMatch`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GrpcMethodMatch {
    /// `"Exact"` or `"RegularExpression"`.
    #[serde(rename = "type", default)]
    pub match_type: Option<String>,
    /// Service name.
    #[serde(default)]
    pub service: Option<String>,
    /// Method name.
    #[serde(default)]
    pub method: Option<String>,
}

impl KubeResource for GrpcRoute {
    fn meta(&self) -> &ObjectMeta {
        &self.metadata
    }
}

/// Shared spec for `TCPRoute`, `TLSRoute`, and `UDPRoute`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct L4KubeRouteSpec {
    /// Parent gateways.
    #[serde(default)]
    pub parent_refs: Vec<ParentReference>,
    /// Hostnames (used by `TLSRoute`).
    #[serde(default)]
    pub hostnames: Vec<String>,
    /// Rules.
    #[serde(default)]
    pub rules: Vec<L4KubeRouteRule>,
}

/// Single L4 rule.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct L4KubeRouteRule {
    /// Backend refs.
    #[serde(default)]
    pub backend_refs: Vec<BackendObjectReference>,
}

/// Gateway API `TCPRoute`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TcpRoute {
    /// Metadata.
    #[serde(default)]
    pub metadata: ObjectMeta,
    /// Spec.
    #[serde(default)]
    pub spec: L4KubeRouteSpec,
    /// Current status.
    #[serde(default)]
    pub status: Option<serde_json::Value>,
}

impl KubeResource for TcpRoute {
    fn meta(&self) -> &ObjectMeta {
        &self.metadata
    }
}

/// Gateway API `TLSRoute`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TlsRoute {
    /// Metadata.
    #[serde(default)]
    pub metadata: ObjectMeta,
    /// Spec.
    #[serde(default)]
    pub spec: L4KubeRouteSpec,
    /// Current status.
    #[serde(default)]
    pub status: Option<serde_json::Value>,
}

impl KubeResource for TlsRoute {
    fn meta(&self) -> &ObjectMeta {
        &self.metadata
    }
}

/// Gateway API `UDPRoute`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UdpRoute {
    /// Metadata.
    #[serde(default)]
    pub metadata: ObjectMeta,
    /// Spec.
    #[serde(default)]
    pub spec: L4KubeRouteSpec,
    /// Current status.
    #[serde(default)]
    pub status: Option<serde_json::Value>,
}

impl KubeResource for UdpRoute {
    fn meta(&self) -> &ObjectMeta {
        &self.metadata
    }
}

/// Gateway API `ReferenceGrant`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ReferenceGrant {
    /// Metadata.
    #[serde(default)]
    pub metadata: ObjectMeta,
    /// Spec.
    #[serde(default)]
    pub spec: ReferenceGrantSpec,
}

/// `ReferenceGrantSpec`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ReferenceGrantSpec {
    /// Permitted source referrers.
    #[serde(default)]
    pub from: Vec<ReferenceGrantFrom>,
    /// Permitted target resources.
    #[serde(default)]
    pub to: Vec<ReferenceGrantTo>,
}

/// `ReferenceGrantFrom`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ReferenceGrantFrom {
    /// Source API group.
    pub group: String,
    /// Source resource kind.
    pub kind: String,
    /// Source namespace.
    pub namespace: String,
}

/// `ReferenceGrantTo`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ReferenceGrantTo {
    /// Target API group.
    pub group: String,
    /// Target resource kind.
    pub kind: String,
    /// Optional specific resource name (`None` or empty allows all).
    #[serde(default)]
    pub name: Option<String>,
}

impl KubeResource for ReferenceGrant {
    fn meta(&self) -> &ObjectMeta {
        &self.metadata
    }
}

/// Gateway API `BackendTLSPolicy`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BackendTlsPolicy {
    /// Metadata.
    #[serde(default)]
    pub metadata: ObjectMeta,
    /// Spec.
    #[serde(default)]
    pub spec: BackendTlsPolicySpec,
}

/// `BackendTlsPolicySpec`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BackendTlsPolicySpec {
    /// Target `Service` references.
    #[serde(default)]
    pub target_refs: Vec<BackendPolicyTargetRef>,
    /// TLS validation settings.
    #[serde(default)]
    pub validation: Option<BackendTlsValidation>,
}

/// Policy `targetRef`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BackendPolicyTargetRef {
    /// Group.
    #[serde(default)]
    pub group: String,
    /// Kind.
    pub kind: String,
    /// Name.
    pub name: String,
    #[doc = "Name of the Service port selected by this policy."]
    #[serde(default)]
    pub section_name: Option<String>,
}

/// `BackendTlsValidation`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BackendTlsValidation {
    /// Expected upstream TLS hostname (SNI).
    #[serde(default)]
    pub hostname: String,
    /// Optional CA cert ConfigMap/Secret refs.
    #[serde(default)]
    pub ca_certificate_refs: Vec<SecretObjectReference>,
    #[doc = "Predefined server trust, mutually exclusive with local CA references."]
    #[serde(default, rename = "wellKnownCACertificates")]
    pub well_known_ca_certificates: Option<String>,
    #[doc = "Explicit SAN constraints require verification independent of the SNI."]
    #[serde(default)]
    pub subject_alt_names: Vec<serde_json::Value>,
}

impl KubeResource for BackendTlsPolicy {
    fn meta(&self) -> &ObjectMeta {
        &self.metadata
    }
}

/// Core `v1` `Service`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Service {
    /// Metadata.
    #[serde(default)]
    pub metadata: ObjectMeta,
    /// Spec.
    #[serde(default)]
    pub spec: ServiceSpec,
    /// Current status (used to read `loadBalancer.ingress[].ip`).
    #[serde(default)]
    pub status: Option<serde_json::Value>,
}

/// `ServiceSpec`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ServiceSpec {
    /// Service type (`ClusterIP`, `LoadBalancer`, `NodePort`).
    #[serde(default, rename = "type")]
    pub service_type: Option<String>,
    /// `ClusterIP` (`"None"` for headless Services).
    #[serde(default, rename = "clusterIP")]
    pub cluster_ip: Option<String>,
    /// Pod selector labels.
    #[serde(default, deserialize_with = "null_as_default")]
    pub selector: BTreeMap<String, String>,
    /// Service ports.
    #[serde(default, deserialize_with = "null_as_default")]
    pub ports: Vec<ServicePort>,
}

/// `ServicePort`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ServicePort {
    /// Optional port name.
    #[serde(default)]
    pub name: Option<String>,
    /// Exposed port number.
    pub port: u16,
    /// Transport protocol (`TCP`, `UDP`).
    #[serde(default)]
    pub protocol: Option<String>,
    /// Application protocol (`kubernetes.io/h2c`, `grpc`, `http`, `https`).
    #[serde(default)]
    pub app_protocol: Option<String>,
    /// Target Pod port (integer or string name).
    #[serde(default)]
    pub target_port: Option<serde_json::Value>,
}

impl KubeResource for Service {
    fn meta(&self) -> &ObjectMeta {
        &self.metadata
    }
}

/// `discovery.k8s.io/v1` `EndpointSlice`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EndpointSlice {
    /// Metadata.
    #[serde(default)]
    pub metadata: ObjectMeta,
    /// Address type (`IPv4`, `IPv6`, `FQDN`).
    #[serde(default)]
    pub address_type: String,
    /// Endpoints.
    #[serde(default, deserialize_with = "null_as_default")]
    pub endpoints: Vec<KubeEndpoint>,
    /// Ports.
    #[serde(default, deserialize_with = "null_as_default")]
    pub ports: Vec<EndpointPort>,
}

/// Single endpoint entry inside an `EndpointSlice`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct KubeEndpoint {
    #[doc = "Replica identity, including its UID when the endpoint is a Pod."]
    #[serde(default)]
    pub target_ref: Option<ObjectMeta>,
    /// IP addresses.
    #[serde(default, deserialize_with = "null_as_default")]
    pub addresses: Vec<String>,
    /// Lifecycle conditions.
    #[serde(default)]
    pub conditions: EndpointConditions,
}

/// `EndpointConditions`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EndpointConditions {
    /// Ready to accept new traffic.
    #[serde(default)]
    pub ready: Option<bool>,
    /// Still able to serve existing/draining traffic.
    #[serde(default)]
    pub serving: Option<bool>,
    /// Pod is terminating.
    #[serde(default)]
    pub terminating: Option<bool>,
}

/// `EndpointPort`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EndpointPort {
    /// Port name.
    #[serde(default)]
    pub name: Option<String>,
    /// Port number.
    #[serde(default)]
    pub port: Option<u16>,
    /// Protocol (`TCP`, `UDP`).
    #[serde(default)]
    pub protocol: Option<String>,
    /// Application protocol.
    #[serde(default)]
    pub app_protocol: Option<String>,
}

impl KubeResource for EndpointSlice {
    fn meta(&self) -> &ObjectMeta {
        &self.metadata
    }
}

/// Core `v1` `Secret`.
#[derive(Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Secret {
    /// API version (`"v1"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub api_version: Option<String>,
    /// Kind (`"Secret"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kind: Option<String>,
    /// Metadata.
    #[serde(default)]
    pub metadata: ObjectMeta,
    /// Secret type (e.g. `"kubernetes.io/tls"` or `"Opaque"`).
    #[serde(rename = "type", default, skip_serializing_if = "Option::is_none")]
    pub secret_type: Option<String>,
    /// Base64-encoded data map.
    #[serde(
        default,
        skip_serializing_if = "BTreeMap::is_empty",
        deserialize_with = "null_as_default"
    )]
    pub data: BTreeMap<String, String>,
}

impl std::fmt::Debug for Secret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Secret")
            .field("name", &self.metadata.name)
            .field("namespace", &self.metadata.namespace)
            .field("version", &self.metadata.resource_version)
            .finish_non_exhaustive()
    }
}

impl KubeResource for Secret {
    fn meta(&self) -> &ObjectMeta {
        &self.metadata
    }
}

/// Core `v1` `ConfigMap`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ConfigMap {
    /// Metadata.
    #[serde(default)]
    pub metadata: ObjectMeta,
    /// String data map.
    #[serde(default, deserialize_with = "null_as_default")]
    pub data: BTreeMap<String, String>,
}

impl KubeResource for ConfigMap {
    fn meta(&self) -> &ObjectMeta {
        &self.metadata
    }
}

/// Shared `spec.targetRef` for `gateway.nozdormu.io/v1alpha1` Policy Attachment CRDs.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PolicyTargetRef {
    /// Target API group (default `"gateway.networking.k8s.io"`).
    #[serde(default)]
    pub group: Option<String>,
    /// Target kind (`"Gateway"`, `"HTTPRoute"`, `"GRPCRoute"`, or `"Service"`).
    pub kind: String,
    /// Target resource name.
    pub name: String,
    /// Optional listener section name when targeting a `Gateway`.
    #[serde(default)]
    pub section_name: Option<String>,
}

/// `gateway.nozdormu.io/v1alpha1` `NozdormuWafPolicy`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NozdormuWafPolicy {
    /// Metadata.
    #[serde(default)]
    pub metadata: ObjectMeta,
    /// Spec.
    #[serde(default)]
    pub spec: WafPolicySpec,
}

/// Spec for [`NozdormuWafPolicy`].
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WafPolicySpec {
    /// Attachment target.
    pub target_ref: PolicyTargetRef,
    /// Mode override: `"off"`, `"detection_only"`, or `"blocking"`.
    #[serde(default)]
    pub mode: Option<String>,
    /// Built-in preset (`"zephrys-fast-semantic"`, `"zephrys-semantic-v3"`) or `ConfigMap` name.
    #[serde(default)]
    pub profile_ref: Option<String>,
    /// When `true`, inspects Phase 1/2 inbound only (no Phase 4 response buffering).
    #[serde(default)]
    pub inbound_only: Option<bool>,
    /// Optional request body inspection window in bytes.
    #[serde(default)]
    pub request_body_inspect_limit: Option<usize>,
    /// Inline `SecLang` directives merged into the synthesized profile.
    #[serde(default)]
    pub directives: Option<String>,
    /// Rule IDs disabled at runtime.
    #[serde(default)]
    pub disabled_rule_ids: Vec<u32>,
    /// Optional flag allowing fresh L1 cache hits to skip WAF inspection.
    #[serde(default)]
    pub skip_on_cache_hit: Option<bool>,
}

impl KubeResource for NozdormuWafPolicy {
    fn meta(&self) -> &ObjectMeta {
        &self.metadata
    }
}

/// `gateway.nozdormu.io/v1alpha1` `NozdormuCachePolicy`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NozdormuCachePolicy {
    /// Metadata.
    #[serde(default)]
    pub metadata: ObjectMeta,
    /// Spec.
    #[serde(default)]
    pub spec: CachePolicySpec,
}

/// Spec for [`NozdormuCachePolicy`].
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CachePolicySpec {
    /// Attachment target.
    pub target_ref: PolicyTargetRef,
    /// Enable/disable L1 in-memory `S3-FIFO` cache.
    #[serde(default)]
    pub l1_enabled: Option<bool>,
    /// Enable/disable L2 `NVMe` cache tier.
    #[serde(default)]
    pub l2_nvme_enabled: Option<bool>,
    /// Default fresh TTL in seconds.
    #[serde(default)]
    pub default_ttl_secs: Option<u64>,
    /// `stale-while-revalidate` window in seconds.
    #[serde(default)]
    pub swr_secs: Option<u64>,
    /// `stale-if-error` window in seconds.
    #[serde(default)]
    pub sie_secs: Option<u64>,
    /// Respect origin `Vary` response header.
    #[serde(default)]
    pub respect_vary: Option<bool>,
    /// Extra request header names included in cache key variance.
    #[serde(default)]
    pub vary_headers: Vec<String>,
    /// Cookie names that bypass cache lookup/store.
    #[serde(default)]
    pub bypass_cookies: Vec<String>,
    /// Maximum cacheable object size in bytes.
    #[serde(default)]
    pub max_object_bytes: Option<u64>,
}

impl KubeResource for NozdormuCachePolicy {
    fn meta(&self) -> &ObjectMeta {
        &self.metadata
    }
}

/// `gateway.nozdormu.io/v1alpha1` `NozdormuShieldPolicy`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NozdormuShieldPolicy {
    /// Metadata.
    #[serde(default)]
    pub metadata: ObjectMeta,
    /// Spec.
    #[serde(default)]
    pub spec: ShieldPolicySpec,
}

/// Spec for [`NozdormuShieldPolicy`].
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ShieldPolicySpec {
    /// Attachment target.
    pub target_ref: PolicyTargetRef,
    /// Enable/disable Origin Shield on target.
    #[serde(default)]
    pub enabled: Option<bool>,
    /// Shield topology (`"peer-ring"` or `"dedicated"`).
    #[serde(default)]
    pub mode: Option<String>,
    /// Backing headless or dedicated `Service` name.
    #[serde(default)]
    pub headless_service: Option<String>,
    /// Optional namespace override for `headless_service`.
    #[serde(default)]
    pub namespace: Option<String>,
    /// Target port on shield pods.
    #[serde(default)]
    pub port: Option<u16>,
    /// Maximum shield forwarding hops for loop prevention.
    #[serde(default)]
    pub max_hops: Option<u8>,
}

impl KubeResource for NozdormuShieldPolicy {
    fn meta(&self) -> &ObjectMeta {
        &self.metadata
    }
}

/// `gateway.nozdormu.io/v1alpha1` `NozdormuTrafficPolicy`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NozdormuTrafficPolicy {
    /// Metadata.
    #[serde(default)]
    pub metadata: ObjectMeta,
    /// Spec.
    #[serde(default)]
    pub spec: TrafficPolicySpec,
}

/// Spec for [`NozdormuTrafficPolicy`].
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TrafficPolicySpec {
    /// Attachment target.
    pub target_ref: PolicyTargetRef,
    /// Optional GCRA rate limit.
    #[serde(default)]
    pub rate_limit: Option<RateLimitPolicySpec>,
    /// Optional IPv4/IPv6 CIDR access control list.
    #[serde(default)]
    pub ip_acl: Option<IpAclPolicySpec>,
    /// Optional pure-Rust response compression settings.
    #[serde(default)]
    pub compression: Option<CompressionPolicySpec>,
    /// Optional bounded retry settings.
    #[serde(default)]
    pub retry: Option<RetryPolicySpec>,
    /// Optional downstream client mTLS policy (Gateway-scoped).
    #[serde(default)]
    pub client_mtls: Option<ClientMtlsPolicySpec>,
    /// Optional strict post-quantum ML-KEM TLS policy (Gateway-scoped).
    #[serde(default)]
    pub pqc_strict: Option<bool>,
    /// Optional HTTP/3 `Alt-Svc` advertisement.
    #[serde(default)]
    pub h3_alt_svc: Option<bool>,
}

/// Rate-limit spec inside [`TrafficPolicySpec`].
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RateLimitPolicySpec {
    /// Sustained requests per second.
    pub requests_per_sec: u64,
    /// Burst allowance.
    #[serde(default)]
    pub burst: Option<u64>,
    /// Key selector (`"client_ip"`, `"header"`, or `"path"`).
    #[serde(default)]
    pub key: Option<String>,
    /// Optional header name when `key == "header"`.
    #[serde(default)]
    pub header_name: Option<String>,
}

/// IP CIDR ACL spec inside [`TrafficPolicySpec`].
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct IpAclPolicySpec {
    /// Allowed CIDRs.
    #[serde(default)]
    pub allow_cidrs: Vec<String>,
    /// Denied CIDRs.
    #[serde(default)]
    pub deny_cidrs: Vec<String>,
}

/// Compression spec inside [`TrafficPolicySpec`].
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CompressionPolicySpec {
    /// Enable gzip.
    #[serde(default)]
    pub gzip: bool,
    /// Enable brotli.
    #[serde(default)]
    pub brotli: bool,
    /// Minimum response bytes to compress.
    #[serde(default)]
    pub min_bytes: Option<usize>,
}

/// Retry spec inside [`TrafficPolicySpec`].
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RetryPolicySpec {
    /// Maximum total attempts including the initial try.
    pub max_attempts: u32,
    /// Status codes eligible for retry.
    #[serde(default)]
    pub retry_on_statuses: Vec<u16>,
    /// Retry on connect/reset errors.
    #[serde(default)]
    pub retry_on_connect_error: Option<bool>,
    /// Base backoff delay in milliseconds.
    #[serde(default)]
    pub backoff_base_ms: Option<u64>,
}

/// Downstream client mTLS spec inside [`TrafficPolicySpec`].
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ClientMtlsPolicySpec {
    /// `"none"`, `"optional"`, or `"require"`.
    #[serde(default)]
    pub mode: Option<String>,
    /// `ConfigMap` containing `ca.crt`.
    #[serde(default)]
    pub ca_config_map_ref: Option<String>,
    /// `Secret` containing base64 `ca.crt`.
    #[serde(default)]
    pub ca_secret_ref: Option<String>,
    /// Optional namespace override.
    #[serde(default)]
    pub namespace: Option<String>,
}

impl KubeResource for NozdormuTrafficPolicy {
    fn meta(&self) -> &ObjectMeta {
        &self.metadata
    }
}

/// Custom resource `gateway.nozdormu.io/v1alpha1` `NozdormuMeshPolicy`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NozdormuMeshPolicy {
    /// Metadata.
    #[serde(default)]
    pub metadata: ObjectMeta,
    /// Spec.
    #[serde(default)]
    pub spec: MeshPolicySpec,
}

/// Spec for [`NozdormuMeshPolicy`].
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MeshPolicySpec {
    /// Attachment target (`Gateway` or `HTTPRoute`).
    pub target_ref: PolicyTargetRef,
    /// Enables or disables mesh steering for this target.
    #[serde(default)]
    pub enabled: Option<bool>,
    /// Execution mode (`"off"`, `"observe"`, `"simulate"`, `"enforce"`).
    #[serde(default)]
    pub mode: Option<String>,
    /// Maximum intermediate relay hops (`0..=3`, default `2`).
    #[serde(default)]
    pub max_relay_hops: Option<u8>,
    /// Explicit peer roster entries for static/Kubernetes discovery.
    #[serde(default, deserialize_with = "null_as_default")]
    pub peers: Vec<MeshPeerCrdSpec>,
}

/// Peer endpoint entry inside [`MeshPolicySpec`].
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MeshPeerCrdSpec {
    /// Peer `PoP` node identifier.
    pub node_id: String,
    /// Reachable UDP probe/LSA address (`ip:port`).
    pub probe_addr: String,
    /// Reachable UDP QUIC relay address (`ip:port`).
    pub relay_addr: String,
    /// Optional geographic region tag.
    #[serde(default)]
    pub region: Option<String>,
    /// Whether this peer permits transit relay forwarding.
    #[serde(default)]
    pub can_relay: Option<bool>,
}

impl KubeResource for NozdormuMeshPolicy {
    fn meta(&self) -> &ObjectMeta {
        &self.metadata
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn endpoint_slice_tolerates_null_slices_from_k3s() {
        let raw = r#"{
            "metadata": { "name": "controlplane-dbwnk", "namespace": "dmit-ad", "labels": null, "annotations": null },
            "addressType": "IPv4",
            "endpoints": null,
            "ports": null
        }"#;
        let es: EndpointSlice = serde_json::from_str(raw).expect("null slices must deserialize");
        assert_eq!(es.endpoints, Vec::<KubeEndpoint>::new());
        assert_eq!(es.ports, Vec::<EndpointPort>::new());
        assert_eq!(es.metadata.labels, BTreeMap::new());
        assert_eq!(es.metadata.annotations, BTreeMap::new());
    }
}
