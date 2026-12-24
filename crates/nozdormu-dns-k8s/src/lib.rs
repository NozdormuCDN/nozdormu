#![forbid(unsafe_code)]
//! Kubernetes `ExternalDNS`, `RFC 9460` `HTTPS`/`ALPN`, `GSLB`, and `ACME DNS-01` `TXT`
//! provider for `nozdormu-dns`, reusing `nozdormu-k8s-client`.

mod models;
mod provider;
mod translator;

pub use models::{
    AcmeTxtChallenge, DnsGateway, DnsGatewayStatus, DnsHttpRoute, DnsHttpRouteSpec,
    DnsParentReference, DnsZoneSpec, GatewayAddress, GslbEndpointSpec, GslbPoolSpec,
    NozdormuDnsZone, NozdormuGslbPool, StaticDnsRecordSpec,
};
pub use provider::{KubeDnsProvider, KubeDnsProviderConfig, KubeDnsProviderHandle};
pub use translator::{DnsClusterInput, DnsK8sTranslator, DnsTranslatorConfig};
