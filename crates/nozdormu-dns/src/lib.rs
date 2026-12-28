#![forbid(unsafe_code)]
//! `nozdormu-dns` authoritative `DNS` and `GSLB` daemon library (`Standalone` and `Cluster`
//! configuration, runtime orchestration, and graceful drain).

pub mod config;
pub mod error;
pub mod logging;
pub mod runtime;

pub use config::{
    DnsAutomaticTls, DnsClusterConfig, DnsClusterDnsConfig, DnsConfig, DnsForwardConfig,
    DnsGeoConfig, DnsKubernetesConfig, DnsLimitsConfig, DnsListenersConfig, DnsMode,
    DnsObservabilityConfig, DnsPodsMode, DnsProberConfig, DnsRrlConfig, DnsTlsConfig,
    DnsTlsIdentityEntry, StandaloneGeoOverride, StandaloneGslbEndpointConfig,
    StandaloneGslbHealthCheckConfig, StandaloneGslbPoolConfig, StandaloneRecordConfig,
    StandaloneRecordData, StandaloneZoneConfig,
};
pub use error::DnsError;
pub use logging::{apply_logger_config, init_dynamic_logger, is_valid_log_format};
pub use runtime::{DnsDaemonHandle, DnsRuntime};
