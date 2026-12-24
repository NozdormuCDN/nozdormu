#![forbid(unsafe_code)]
//! `nozdormu-dns` authoritative `DNS` and `GSLB` daemon library (`Standalone` and `Cluster`
//! configuration, runtime orchestration, and graceful drain).

pub mod config;
pub mod error;
pub mod runtime;

pub use config::{
    DnsClusterConfig, DnsConfig, DnsGeoConfig, DnsKubernetesConfig, DnsLimitsConfig,
    DnsListenersConfig, DnsMode, DnsProberConfig, DnsRrlConfig, DnsTlsConfig, DnsTlsIdentityEntry,
    StandaloneGeoOverride, StandaloneGslbEndpointConfig, StandaloneGslbHealthCheckConfig,
    StandaloneGslbPoolConfig, StandaloneRecordConfig, StandaloneRecordData, StandaloneZoneConfig,
};
pub use error::DnsError;
pub use runtime::{DnsDaemonHandle, DnsRuntime};
