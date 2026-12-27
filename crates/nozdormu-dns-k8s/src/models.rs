//! Typed Kubernetes `Gateway`, `HTTPRoute`, and `dns.nozdormu.io/v1alpha1` CRD models.

use nozdormu_k8s_client::{KubeResource, ObjectMeta};
use serde::{Deserialize, Deserializer, Serialize};

fn null_as_default<'de, D, T>(deserializer: D) -> Result<T, D::Error>
where
    D: Deserializer<'de>,
    T: Default + Deserialize<'de>,
{
    Ok(Option::<T>::deserialize(deserializer)?.unwrap_or_default())
}

/// Minimal Gateway API `Gateway` projection reading `.status.addresses[]` `LoadBalancer` VIPs.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DnsGateway {
    /// Object metadata.
    #[serde(default)]
    pub metadata: ObjectMeta,
    /// Status containing assigned `LoadBalancer` VIPs.
    #[serde(default)]
    pub status: DnsGatewayStatus,
}

/// `Gateway.status` projection.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DnsGatewayStatus {
    /// `LoadBalancer` VIP addresses assigned to this Gateway.
    #[serde(default)]
    pub addresses: Vec<GatewayAddress>,
}

/// Single `Gateway.status.addresses[]` entry.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GatewayAddress {
    /// Address type (`"IPAddress"` or `"Hostname"`).
    #[serde(rename = "type", default)]
    pub addr_type: Option<String>,
    /// IPv4, IPv6, or hostname value.
    pub value: String,
}

impl KubeResource for DnsGateway {
    fn meta(&self) -> &ObjectMeta {
        &self.metadata
    }
}

/// Minimal Gateway API `HTTPRoute` projection reading hostnames and `parentRefs`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DnsHttpRoute {
    /// Object metadata.
    #[serde(default)]
    pub metadata: ObjectMeta,
    /// Spec.
    #[serde(default)]
    pub spec: DnsHttpRouteSpec,
}

/// `HTTPRoute.spec` projection.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DnsHttpRouteSpec {
    /// Parent Gateways.
    #[serde(default)]
    pub parent_refs: Vec<DnsParentReference>,
    /// Hostnames routed through the parent Gateway.
    #[serde(default)]
    pub hostnames: Vec<String>,
}

/// Parent `Gateway` reference.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DnsParentReference {
    /// Optional namespace override.
    #[serde(default)]
    pub namespace: Option<String>,
    /// Gateway name.
    pub name: String,
}

impl KubeResource for DnsHttpRoute {
    fn meta(&self) -> &ObjectMeta {
        &self.metadata
    }
}

/// `dns.nozdormu.io/v1alpha1` `NozdormuDnsZone` CRD.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NozdormuDnsZone {
    /// Object metadata.
    #[serde(default)]
    pub metadata: ObjectMeta,
    /// Zone spec.
    #[serde(default)]
    pub spec: DnsZoneSpec,
}

/// Spec for [`NozdormuDnsZone`].
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DnsZoneSpec {
    /// Authoritative zone origin (e.g. `"example.com"`).
    pub origin: String,
    /// Default record TTL in seconds.
    #[serde(default)]
    pub default_ttl: Option<u32>,
    /// Primary authoritative NS hostname for `SOA`.
    #[serde(default)]
    pub primary_ns: Option<String>,
    /// Admin mailbox for `SOA`.
    #[serde(default)]
    pub admin_mbox: Option<String>,
    /// Synthesize RFC 9460 `HTTPS(alpn=h3,h2)` records alongside `A`/`AAAA`.
    #[serde(default)]
    pub enable_https_svcb: Option<bool>,
    /// Apex `NS` records.
    #[serde(default)]
    pub ns_records: Vec<String>,
    /// Optional static DNS records inside this zone.
    #[serde(default)]
    pub static_records: Vec<StaticDnsRecordSpec>,
    /// Live ACME `DNS-01` `_acme-challenge` `TXT` challenge records.
    #[serde(default)]
    pub acme_txt_challenges: Vec<AcmeTxtChallenge>,
}

/// Static DNS record declared inside [`DnsZoneSpec`].
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StaticDnsRecordSpec {
    /// Relative or FQDN record name.
    pub name: String,
    /// Record type (`"A"`, `"AAAA"`, `"CNAME"`, `"TXT"`).
    pub record_type: String,
    /// Record value string.
    pub value: String,
    /// Optional TTL override.
    #[serde(default)]
    pub ttl: Option<u32>,
}

/// Dynamic ACME `DNS-01` `TXT` challenge record entry.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AcmeTxtChallenge {
    /// Challenge record name (e.g. `"_acme-challenge.app.example.com"` or `"_acme-challenge.app"`).
    pub name: String,
    /// TXT token validation string.
    pub value: String,
    /// Optional TTL override (defaults to `60`).
    #[serde(default)]
    pub ttl: Option<u32>,
}

impl KubeResource for NozdormuDnsZone {
    fn meta(&self) -> &ObjectMeta {
        &self.metadata
    }
}

/// `dns.nozdormu.io/v1alpha1` `NozdormuGslbPool` CRD.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NozdormuGslbPool {
    /// Object metadata.
    #[serde(default)]
    pub metadata: ObjectMeta,
    /// Pool spec.
    #[serde(default)]
    pub spec: GslbPoolSpec,
}

/// Spec for [`NozdormuGslbPool`].
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GslbPoolSpec {
    /// Target FQDN served by this multi-cluster GSLB pool.
    pub fqdn: String,
    /// Optional owning zone origin (inferred from longest matching zone when absent).
    #[serde(default)]
    pub zone_origin: Option<String>,
    /// Answer TTL in seconds.
    #[serde(default)]
    pub ttl_secs: Option<u32>,
    /// Maximum returned answers per response.
    #[serde(default)]
    pub max_answers: Option<usize>,
    /// Whether to synthesize RFC 9460 `HTTPS(alpn=h3,h2)` records for this GSLB FQDN.
    #[serde(default)]
    pub synthesize_https: Option<bool>,
    /// Candidate multi-cluster VIP endpoints.
    #[serde(default)]
    pub endpoints: Vec<GslbEndpointSpec>,
}

/// Endpoint entry inside [`GslbPoolSpec`].
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GslbEndpointSpec {
    /// Stable endpoint identifier.
    #[serde(default)]
    pub id: String,
    /// Optional IPv4 address.
    #[serde(default)]
    pub ipv4: Option<String>,
    /// Optional IPv6 address.
    #[serde(default)]
    pub ipv6: Option<String>,
    /// Optional region code.
    #[serde(default)]
    pub region: Option<String>,
    /// Optional ISO country code.
    #[serde(default)]
    pub country: Option<String>,
    /// Relative scheduling weight (`>= 1`).
    #[serde(default)]
    pub weight: Option<u32>,
    /// Optional active TCP/TLS probe port.
    #[serde(default)]
    pub probe_port: Option<u16>,
}

/// Core `v1/Service` projection for Kubernetes Cluster DNS compilation.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct KubeService {
    /// Object metadata.
    #[serde(default)]
    pub metadata: ObjectMeta,
    /// Service spec.
    #[serde(default)]
    pub spec: KubeServiceSpec,
}

/// `Service.spec` projection.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct KubeServiceSpec {
    /// Service type (`ClusterIP`, `NodePort`, `LoadBalancer`, `ExternalName`).
    #[serde(rename = "type", default)]
    pub service_type: Option<String>,
    /// Primary `ClusterIP` (`"None"` for Headless Services).
    #[serde(rename = "clusterIP", default)]
    pub cluster_ip: Option<String>,
    /// Dual-stack `ClusterIPs` (`["None"]` for Headless).
    #[serde(rename = "clusterIPs", default, deserialize_with = "null_as_default")]
    pub cluster_ips: Vec<String>,
    /// Target hostname when `type == "ExternalName"`.
    #[serde(default)]
    pub external_name: Option<String>,
    /// When `true`, include non-Ready endpoints in Headless Service DNS answers.
    #[serde(default)]
    pub publish_not_ready_addresses: bool,
    /// Exposed ports (used for `SRV` records).
    #[serde(default, deserialize_with = "null_as_default")]
    pub ports: Vec<KubeServicePort>,
}

/// Single port entry in `Service.spec.ports[]`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct KubeServicePort {
    /// Optional port name (required for `SRV` owner `_name._proto`).
    #[serde(default)]
    pub name: Option<String>,
    /// Protocol (`TCP`, `UDP`, `SCTP`; defaults to `TCP`).
    #[serde(default)]
    pub protocol: Option<String>,
    /// Service port number.
    #[serde(default)]
    pub port: u16,
}

impl KubeResource for KubeService {
    fn meta(&self) -> &ObjectMeta {
        &self.metadata
    }
}

/// `discovery.k8s.io/v1/EndpointSlice` projection.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct KubeEndpointSlice {
    /// Object metadata (matches parent Service via `labels["kubernetes.io/service-name"]`).
    #[serde(default)]
    pub metadata: ObjectMeta,
    /// Address family (`IPv4`, `IPv6`, `FQDN`).
    #[serde(default)]
    pub address_type: Option<String>,
    /// Endpoints belonging to this slice.
    #[serde(default, deserialize_with = "null_as_default")]
    pub endpoints: Vec<KubeEndpointEntry>,
    /// Ports exposed by this slice.
    #[serde(default, deserialize_with = "null_as_default")]
    pub ports: Vec<KubeEndpointPort>,
}

/// Single endpoint entry inside `EndpointSlice.endpoints[]`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct KubeEndpointEntry {
    /// Endpoint IP addresses.
    #[serde(default, deserialize_with = "null_as_default")]
    pub addresses: Vec<String>,
    /// Optional endpoint hostname (used for `StatefulSet` `<pod>.<svc>.<ns>.svc.<domain>`).
    #[serde(default)]
    pub hostname: Option<String>,
    /// Endpoint readiness conditions.
    #[serde(default)]
    pub conditions: Option<KubeEndpointConditions>,
}

/// `EndpointSlice.endpoints[].conditions`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct KubeEndpointConditions {
    /// Whether the endpoint is ready to serve traffic.
    #[serde(default)]
    pub ready: Option<bool>,
}

/// `EndpointSlice.ports[]`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct KubeEndpointPort {
    /// Optional port name.
    #[serde(default)]
    pub name: Option<String>,
    /// Protocol (`TCP`, `UDP`, `SCTP`).
    #[serde(default)]
    pub protocol: Option<String>,
    /// Target port number.
    #[serde(default)]
    pub port: Option<u16>,
}

impl KubeResource for KubeEndpointSlice {
    fn meta(&self) -> &ObjectMeta {
        &self.metadata
    }
}

/// Core `v1/Node` projection for replacing K3s `NodeHosts`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct KubeNode {
    /// Object metadata (`metadata.name` is the node hostname).
    #[serde(default)]
    pub metadata: ObjectMeta,
    /// Node status containing `addresses[]`.
    #[serde(default)]
    pub status: KubeNodeStatus,
}

/// `Node.status` projection.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct KubeNodeStatus {
    /// Node network addresses.
    #[serde(default, deserialize_with = "null_as_default")]
    pub addresses: Vec<KubeNodeAddress>,
}

/// Single `Node.status.addresses[]` entry.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct KubeNodeAddress {
    /// Address type (`InternalIP`, `ExternalIP`, `Hostname`).
    #[serde(rename = "type", default)]
    pub addr_type: String,
    /// Address string.
    #[serde(default)]
    pub address: String,
}

impl KubeResource for KubeNode {
    fn meta(&self) -> &ObjectMeta {
        &self.metadata
    }
}

impl KubeResource for NozdormuGslbPool {
    fn meta(&self) -> &ObjectMeta {
        &self.metadata
    }
}
