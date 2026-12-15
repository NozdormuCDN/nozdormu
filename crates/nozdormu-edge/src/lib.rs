#![forbid(unsafe_code)]
//! `nozdormu-edge` standalone data-plane runtime, TOML configuration loader, and `SO_REUSEPORT`
//! multi-listener server orchestration.

pub mod config;
pub mod error;
pub mod runtime;
pub mod socket;

pub use config::{
    AdminConfig, ClusterConfig, EdgeAccessLogConfig, EdgeConfig, EdgeMode, ListenersConfig,
    PemCertConfig, StandaloneCacheConfig, StandaloneCertConfig, StandaloneHealthCheckConfig,
    StandaloneLbPolicy, StandaloneOriginMtlsConfig, StandaloneSiteCachePolicy,
    StandaloneSiteConfig, StandaloneSiteGovernanceConfig, StandaloneUpstreamConfig,
    StandaloneUrlAuthConfig, StandaloneWafFile, StandaloneWafProfileConfig, TlsConfig,
    UpstreamEndpointConfig,
};
pub use error::EdgeError;
pub use runtime::{EdgeRuntime, EdgeServerHandle};
pub use socket::{bind_tcp_listener, bind_udp_socket};
