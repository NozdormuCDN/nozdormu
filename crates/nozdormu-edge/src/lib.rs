#![forbid(unsafe_code)]
//! `nozdormu-edge` standalone data-plane runtime, TOML configuration loader, and `SO_REUSEPORT`
//! multi-listener server orchestration.

pub mod applier;
pub mod cli;
pub mod config;
pub mod error;
pub mod extensions;
pub mod front;
mod gateway_watch;
pub mod ipc;
pub mod runtime;
pub mod socket;
pub mod worker;

pub use applier::GatewayApplier;
pub use cli::run_cli_with_extensions;
pub use config::{
    AdminConfig, ClusterConfig, EdgeAccessLogConfig, EdgeConfig, EdgeMode, EdgeRole,
    KubernetesConfig, ListenersConfig, MeshConfig, PemCertConfig, StandaloneCacheConfig,
    StandaloneCertConfig, StandaloneHealthCheckConfig, StandaloneLbPolicy,
    StandaloneOriginMtlsConfig, StandaloneSiteCachePolicy, StandaloneSiteConfig,
    StandaloneSiteGovernanceConfig, StandaloneUpstreamConfig, StandaloneUrlAuthConfig,
    StandaloneWafFile, StandaloneWafProfileConfig, TlsConfig, UpstreamEndpointConfig,
};
pub use error::EdgeError;
pub use extensions::EdgeExtensions;
pub use front::{FrontHandle, FrontRuntime};
pub use nozdormu_edge_proxy::{
    DEFAULT_MODULE_MAX_BODY_BYTES, EdgeModule, InboundWafFastHandle, ModuleCapabilities,
    ModuleRegistry, ModuleRequest, ModuleResponse, StagedWafStore, UnsupportedWafEngine,
    WafAuditSink, WafEngine, WafError, WafProfileStore, WafSession, WafStore, WafSubsystem,
};
pub use nozdormu_gateway_ir::{
    FeatureOverride, GatewayFeatureDefaults, GlobalFeatureGates, GlobalFeatureMode,
    RouteFeatureFlags, StaticDirSpec,
};
pub use runtime::{EdgeRuntime, EdgeServerHandle};
pub use socket::{bind_tcp_listener, bind_udp_socket, bind_udp_socket_with_buf};
pub use worker::{WorkerHandle, WorkerRuntime};
