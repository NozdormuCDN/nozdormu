#![forbid(unsafe_code)]
//! Kubernetes `ExternalDNS`, `RFC 9460` `HTTPS`/`ALPN`, `GSLB`, and `ACME DNS-01` `TXT`
//! provider for `nozdormu-dns`, reusing `nozdormu-k8s-client`.

mod cluster_translator;
mod models;
mod provider;
mod translator;

pub use cluster_translator::{ClusterDnsInput, ClusterDnsTranslator};
pub use models::{
    AcmeTxtChallenge, DnsGateway, DnsGatewayStatus, DnsHttpRoute, DnsHttpRouteSpec,
    DnsParentReference, DnsZoneSpec, GatewayAddress, GslbEndpointSpec, GslbPoolSpec,
    KubeEndpointConditions, KubeEndpointEntry, KubeEndpointPort, KubeEndpointSlice, KubeNode,
    KubeNodeAddress, KubeNodeStatus, KubeService, KubeServicePort, KubeServiceSpec,
    NozdormuDnsZone, NozdormuGslbPool, StaticDnsRecordSpec,
};
pub use provider::{
    KubeDnsProvider, KubeDnsProviderConfig, KubeDnsProviderHandle, KubeDnsUpdate,
    KubeWatchMetricsSnapshot, KubeWatchResourceStats, KubeWatchTelemetry,
};
pub use translator::{DnsClusterInput, DnsK8sTranslator, DnsTranslatorConfig};
