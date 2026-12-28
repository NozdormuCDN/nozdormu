//! Explicit `TOML` configuration schema and validation for `nozdormu-dns` (zero implicit
//! environment variable reads).

use std::fs;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use nozdormu_dns_agent::DnsAgentConfig;
use nozdormu_dns_dnssec::{
    DNSKEY_FLAGS_KSK, DNSKEY_FLAGS_ZSK, DNSSEC_ALG_ECDSAP256SHA256, DnssecKeyPair, compute_key_tag,
    dnskey_wire_rdata,
};
use nozdormu_dns_gslb::{
    ActiveVipProberConfig, ClusterDnsConfig, DEFAULT_CLUSTER_DOMAIN, DEFAULT_CLUSTER_TTL_SECS,
    PodsMode,
};
use nozdormu_dns_server::{
    DEFAULT_FORWARD_CACHE_MAX_ENTRIES, DEFAULT_FORWARD_MAX_INFLIGHT, DnsServerConfig,
    ForwardConfig, HotReloadableCertResolver, ObservabilityConfig, RrlConfig, TlsIdentityConfig,
    TlsKeySource,
};
use nozdormu_proto::{
    DnsClusterSnapshot, DnsRecordConfig, DnsRecordData, DnsRecordId, DnsZoneConfig, DnsZoneId,
    EdgeDnssecKeyMaterial, GeoOverrideRule, GslbEndpoint, GslbPoolConfig, GslbPoolId,
    HealthCheckConfig, NodeId, Revision, SecretBytes, SecretText, TenantId,
};
use rustls::pki_types::PrivateKeyDer;
use rustls::pki_types::pem::PemObject as _;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::error::DnsError;

const fn default_true() -> bool {
    true
}

const fn default_drain_timeout_secs() -> u64 {
    5
}

const fn default_udp_workers() -> usize {
    1
}

const fn default_idle_timeout_secs() -> u64 {
    10
}

const fn default_max_connections() -> usize {
    4096
}

const fn default_doh_max_body_bytes() -> usize {
    65_536
}

const fn default_rrl_responses_per_sec() -> u32 {
    100
}

const fn default_rrl_burst() -> u32 {
    200
}

const fn default_rrl_slip_ratio() -> u32 {
    2
}

const fn default_rrl_ipv4_prefix() -> u8 {
    24
}

const fn default_rrl_ipv6_prefix() -> u8 {
    56
}

const fn default_rrl_max_entries() -> usize {
    4096
}

const fn default_soa_serial() -> u32 {
    1
}

const fn default_soa_refresh_secs() -> u32 {
    3600
}

const fn default_soa_retry_secs() -> u32 {
    600
}

const fn default_soa_expire_secs() -> u32 {
    86_400
}

const fn default_soa_min_ttl_secs() -> u32 {
    60
}

const fn default_record_ttl() -> u32 {
    60
}

const fn default_weight() -> u32 {
    100
}

const fn default_gslb_max_answers() -> usize {
    2
}

const fn default_gslb_ttl_secs() -> u32 {
    30
}

const fn default_gslb_overload_bps() -> u32 {
    9000
}

const fn default_gslb_error_5xx_bps() -> u32 {
    1000
}

const fn default_hc_interval_secs() -> u64 {
    10
}

const fn default_hc_timeout_secs() -> u64 {
    3
}

const fn default_hc_unhealthy() -> u32 {
    3
}

const fn default_hc_healthy() -> u32 {
    2
}

const fn default_heartbeat_interval_ms() -> u64 {
    10_000
}

const fn default_reconnect_base_delay_ms() -> u64 {
    500
}

const fn default_reconnect_max_delay_ms() -> u64 {
    30_000
}

fn default_log_level() -> String {
    "info".to_owned()
}

fn default_log_format() -> String {
    "text".to_owned()
}

const fn default_slow_query_ms() -> u64 {
    50
}

const fn default_error_log_per_sec() -> u32 {
    20
}

const fn default_error_log_burst() -> u32 {
    50
}

const fn default_recent_errors_cap() -> usize {
    128
}

const fn default_reload_interval_secs() -> u64 {
    5
}

/// Observability, `CoreDNS` compatibility metrics, slow-query logging, and hot-reload settings
/// (`[observability]`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DnsObservabilityConfig {
    /// Emit `CoreDNS`-compatible `coredns_*` metrics alongside native `nozdormu_dns_*` metrics.
    #[serde(default = "default_true")]
    pub compat_coredns_metrics: bool,
    /// Log & record queries slower than this threshold in milliseconds (`0` disables).
    #[serde(default = "default_slow_query_ms")]
    pub slow_query_threshold_ms: u64,
    /// Steady-state error/slow-query log rate limit (entries/sec).
    #[serde(default = "default_error_log_per_sec")]
    pub error_log_per_sec: u32,
    /// Burst capacity for error/slow-query log rate limiting.
    #[serde(default = "default_error_log_burst")]
    pub error_log_burst: u32,
    /// Maximum events retained in `/debug/recent-errors`.
    #[serde(default = "default_recent_errors_cap")]
    pub recent_errors_capacity: usize,
    /// Optional domain suffixes captured into diagnostics regardless of latency/rcode.
    #[serde(default)]
    pub debug_domains: Vec<String>,
    /// Polling interval in seconds for config-file hot-reload (`0` disables polling; `SIGHUP` remains active).
    #[serde(default = "default_reload_interval_secs")]
    pub reload_interval_secs: u64,
}

impl Default for DnsObservabilityConfig {
    fn default() -> Self {
        Self {
            compat_coredns_metrics: true,
            slow_query_threshold_ms: default_slow_query_ms(),
            error_log_per_sec: default_error_log_per_sec(),
            error_log_burst: default_error_log_burst(),
            recent_errors_capacity: default_recent_errors_cap(),
            debug_domains: Vec::new(),
            reload_interval_secs: default_reload_interval_secs(),
        }
    }
}

impl DnsObservabilityConfig {
    /// Converts to server-layer [`ObservabilityConfig`].
    #[must_use]
    pub fn to_server_config(&self) -> ObservabilityConfig {
        ObservabilityConfig {
            compat_coredns_metrics: self.compat_coredns_metrics,
            slow_query_threshold_ms: self.slow_query_threshold_ms,
            error_log_per_sec: self.error_log_per_sec,
            error_log_burst: self.error_log_burst,
            recent_errors_capacity: self.recent_errors_capacity,
            debug_domains: self.debug_domains.clone(),
        }
    }
}

fn default_tenant_id() -> String {
    "standalone".to_owned()
}

fn default_hc_path() -> String {
    "/healthz".to_owned()
}

fn default_https_target() -> String {
    ".".to_owned()
}

/// Execution mode for the `nozdormu-dns` daemon.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum DnsMode {
    /// Self-contained authoritative `DNS` node driven by local `TOML` zones, `GSLB` pools,
    /// `DNSSEC` `PKCS#8` keys, and `MMDB` / override rules.
    #[default]
    Standalone,
    /// Control-plane-connected cluster node syncing via `nozdormu-dns-agent` with `NOZDNSS1`
    /// offline autonomous snapshot recovery.
    Cluster,
    /// Kubernetes `ExternalDNS` / `GSLB` / `ACME DNS-01` controller mode watching `Gateway`,
    /// `HTTPRoute`, `NozdormuDnsZone`, and `NozdormuGslbPool`.
    Kubernetes,
}

const fn default_cluster_ttl_secs() -> u32 {
    DEFAULT_CLUSTER_TTL_SECS
}

const fn default_forward_cache_max_entries() -> usize {
    DEFAULT_FORWARD_CACHE_MAX_ENTRIES
}

const fn default_forward_max_inflight() -> usize {
    DEFAULT_FORWARD_MAX_INFLIGHT
}

const fn default_forward_min_ttl_secs() -> u32 {
    1
}

const fn default_forward_max_ttl_secs() -> u32 {
    30
}

const fn default_forward_timeout_ms() -> u64 {
    2000
}

fn default_cluster_domain() -> String {
    DEFAULT_CLUSTER_DOMAIN.to_owned()
}

fn default_resolv_conf_path() -> PathBuf {
    PathBuf::from("/etc/resolv.conf")
}

/// Pods DNS synthesis mode inside `[kubernetes.cluster_dns]`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum DnsPodsMode {
    /// Synthesize `<ip-dashed>.<ns>.pod.<cluster-domain>` (`pods insecure`).
    #[default]
    Insecure,
    /// Disable synthetic pod DNS records.
    Disabled,
}

impl From<DnsPodsMode> for PodsMode {
    fn from(m: DnsPodsMode) -> Self {
        match m {
            DnsPodsMode::Insecure => Self::Insecure,
            DnsPodsMode::Disabled => Self::Disabled,
        }
    }
}

/// Kubernetes internal Cluster DNS configuration (`[kubernetes.cluster_dns]`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DnsClusterDnsConfig {
    /// Enable Cluster DNS (`cluster.local` + `NodeHosts` + reverse `PTR`).
    #[serde(default)]
    pub enabled: bool,
    /// Cluster domain origin (default `"cluster.local"`).
    #[serde(default = "default_cluster_domain")]
    pub cluster_domain: String,
    /// Synthesized record TTL in seconds (default `5`).
    #[serde(default = "default_cluster_ttl_secs")]
    pub ttl_secs: u32,
    /// Pod hostname synthesis mode (`insecure` or `disabled`).
    #[serde(default)]
    pub pods_mode: DnsPodsMode,
    /// Watch `/api/v1/nodes` to synthesize K3s/K8s node hostnames without `CoreDNS` `NodeHosts`.
    #[serde(default = "default_true")]
    pub watch_nodes: bool,
    /// Optional path to an `/etc/hosts`-format file merged into node hostnames.
    #[serde(default)]
    pub hosts_file: Option<PathBuf>,
    /// Optional IPv4 address advertised for `ns.dns.<cluster-domain>` (defaults to `10.43.0.10`).
    #[serde(default)]
    pub ns_ip: Option<Ipv4Addr>,
}

impl Default for DnsClusterDnsConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            cluster_domain: default_cluster_domain(),
            ttl_secs: default_cluster_ttl_secs(),
            pods_mode: DnsPodsMode::Insecure,
            watch_nodes: true,
            hosts_file: None,
            ns_ip: None,
        }
    }
}

impl DnsClusterDnsConfig {
    /// Converts to [`ClusterDnsConfig`].
    #[must_use]
    pub fn to_gslb_config(&self) -> ClusterDnsConfig {
        ClusterDnsConfig {
            cluster_domain: self.cluster_domain.clone(),
            ttl_secs: self.ttl_secs,
            pods_mode: self.pods_mode.into(),
            ns_ip: self.ns_ip,
        }
    }
}

/// Upstream recursive forwarding and TTL cache settings (`[forward]`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DnsForwardConfig {
    /// Enable recursive forwarding + sharded TTL cache for non-authoritative `RD=1` queries.
    #[serde(default)]
    pub enabled: bool,
    /// Path to `resolv.conf` used when `upstreams` is empty.
    #[serde(default = "default_resolv_conf_path")]
    pub resolv_conf_path: PathBuf,
    /// Explicit upstream targets (`"223.5.5.5"`, `"udp://..."`, `"tcp://..."`, `"tls://ip:853#sni"`).
    #[serde(default)]
    pub upstreams: Vec<String>,
    /// Additional IP addresses excluded from `resolv.conf` (prevents self-forwarding loops).
    #[serde(default)]
    pub exclude_ips: Vec<std::net::IpAddr>,
    /// Optional PEM root CA certificate file for verifying encrypted DoT upstreams.
    #[serde(default)]
    pub ca_cert_path: Option<PathBuf>,
    /// Maximum cached entries across 64 shards.
    #[serde(default = "default_forward_cache_max_entries")]
    pub cache_max_entries: usize,
    /// Minimum positive cache TTL in seconds.
    #[serde(default = "default_forward_min_ttl_secs")]
    pub min_ttl_secs: u32,
    /// Maximum positive cache TTL in seconds.
    #[serde(default = "default_forward_max_ttl_secs")]
    pub max_ttl_secs: u32,
    /// Maximum RFC 2308 negative cache TTL (`NXDOMAIN`/`NODATA`) in seconds.
    #[serde(default = "default_forward_max_ttl_secs")]
    pub negative_ttl_secs: u32,
    /// Per-upstream timeout in milliseconds.
    #[serde(default = "default_forward_timeout_ms")]
    pub timeout_ms: u64,
    /// Maximum concurrent in-flight forwarded queries.
    #[serde(default = "default_forward_max_inflight")]
    pub max_inflight: usize,
}

impl Default for DnsForwardConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            resolv_conf_path: default_resolv_conf_path(),
            upstreams: Vec::new(),
            exclude_ips: Vec::new(),
            ca_cert_path: None,
            cache_max_entries: default_forward_cache_max_entries(),
            min_ttl_secs: default_forward_min_ttl_secs(),
            max_ttl_secs: default_forward_max_ttl_secs(),
            negative_ttl_secs: default_forward_max_ttl_secs(),
            timeout_ms: default_forward_timeout_ms(),
            max_inflight: default_forward_max_inflight(),
        }
    }
}

impl DnsForwardConfig {
    /// Converts to [`ForwardConfig`], reading `ca_cert_path` if configured.
    ///
    /// # Errors
    ///
    /// Returns [`DnsError::Config`] if `ca_cert_path` cannot be read.
    pub fn to_forward_config(&self) -> Result<ForwardConfig, DnsError> {
        let ca_pem = match &self.ca_cert_path {
            Some(path) => Some(fs::read_to_string(path).map_err(|e| {
                DnsError::Config(format!(
                    "failed to read forward.ca_cert_path `{}`: {e}",
                    path.display()
                ))
            })?),
            None => None,
        };
        Ok(ForwardConfig {
            enabled: self.enabled,
            resolv_conf_path: self.resolv_conf_path.clone(),
            upstreams: self.upstreams.clone(),
            exclude_ips: self.exclude_ips.clone(),
            ca_pem,
            cache_max_entries: self.cache_max_entries,
            min_ttl_secs: self.min_ttl_secs,
            max_ttl_secs: self.max_ttl_secs,
            negative_ttl_secs: self.negative_ttl_secs,
            timeout: Duration::from_millis(self.timeout_ms.max(100)),
            max_inflight: self.max_inflight,
        })
    }
}

/// Kubernetes `ExternalDNS` / `GSLB` / Cluster DNS configuration (`[kubernetes]`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DnsKubernetesConfig {
    /// Optional path to a YAML kubeconfig file (uses In-Cluster `ServiceAccount` when absent).
    #[serde(default)]
    pub kubeconfig_path: Option<PathBuf>,
    /// Optional explicit `APIServer` base URL (useful for local proxies/tests).
    #[serde(default)]
    pub server_url: Option<String>,
    /// Optional In-Cluster `APIServer` host (defaults to `"kubernetes.default.svc"`).
    #[serde(default)]
    pub in_cluster_host: Option<String>,
    /// Optional In-Cluster `APIServer` port (defaults to `"443"`).
    #[serde(default)]
    pub in_cluster_port: Option<String>,
    /// Fallback authoritative zone origin when no `NozdormuDnsZone` matches an `HTTPRoute`.
    #[serde(default)]
    pub default_zone_origin: Option<String>,
    /// Default record TTL in seconds.
    #[serde(default = "default_record_ttl")]
    pub default_ttl: u32,
    /// Synthesize RFC 9460 `HTTPS(alpn=["h3","h2"])` records automatically.
    #[serde(default = "default_true")]
    pub enable_https_alpn_h3: bool,
    /// Enable watching `Gateway`, `HTTPRoute`, `NozdormuDnsZone`, and `NozdormuGslbPool`.
    #[serde(default = "default_true")]
    pub enable_external_dns: bool,
    /// Optional internal Kubernetes Cluster DNS configuration (`CoreDNS` replacement).
    #[serde(default)]
    pub cluster_dns: Option<DnsClusterDnsConfig>,
}

impl Default for DnsKubernetesConfig {
    fn default() -> Self {
        Self {
            kubeconfig_path: None,
            server_url: None,
            in_cluster_host: None,
            in_cluster_port: None,
            default_zone_origin: None,
            default_ttl: default_record_ttl(),
            enable_https_alpn_h3: true,
            enable_external_dns: true,
            cluster_dns: None,
        }
    }
}

/// Top-level `TOML` configuration for `nozdormu-dns`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DnsConfig {
    /// Operating mode (`standalone` or `cluster`).
    #[serde(default)]
    pub mode: DnsMode,
    /// Tokio worker thread count (`None` defaults to host available parallelism).
    #[serde(default)]
    pub workers: Option<usize>,
    /// Graceful drain timeout in seconds after shutdown signal.
    #[serde(default = "default_drain_timeout_secs")]
    pub drain_timeout_secs: u64,
    /// Tracing log filter level (`info`, `debug`, `warn`, `error`).
    #[serde(default = "default_log_level")]
    pub log_level: String,
    /// Log output format (`"text"` or `"json"`).
    #[serde(default = "default_log_format")]
    pub log_format: String,
    /// Multi-protocol network listeners (`UDP`, `TCP`, `DoT`, `DoH`, `Admin`).
    #[serde(default)]
    pub listeners: DnsListenersConfig,
    /// Server `TLS` configuration for `DoT` and `DoH`.
    #[serde(default)]
    pub tls: DnsTlsConfig,
    /// `UDP` Response Rate Limiting (`RRL`) settings.
    #[serde(default)]
    pub rrl: DnsRrlConfig,
    /// Recursive upstream forwarding and TTL cache settings (`[forward]`).
    #[serde(default)]
    pub forward: DnsForwardConfig,
    /// Observability, `CoreDNS`-compatible metrics, diagnostics, and reload settings.
    #[serde(default)]
    pub observability: DnsObservabilityConfig,
    /// Connection concurrency and idle timeout limits.
    #[serde(default)]
    pub limits: DnsLimitsConfig,
    /// `GeoIP` `.mmdb` database and custom `CIDR`/`ASN` overrides.
    #[serde(default)]
    pub geo: DnsGeoConfig,
    /// Active `VIP` prober settings.
    #[serde(default)]
    pub prober: DnsProberConfig,
    /// Cluster control-plane synchronization settings (`[cluster]`, required in `cluster` mode).
    #[serde(default)]
    pub cluster: Option<DnsClusterConfig>,
    /// Kubernetes `ExternalDNS` / `GSLB` settings (`[kubernetes]`).
    #[serde(default)]
    pub kubernetes: Option<DnsKubernetesConfig>,
    /// Standalone authoritative zones (`[[zones]]`).
    #[serde(default)]
    pub zones: Vec<StandaloneZoneConfig>,
    /// Standalone `GSLB` routing pools (`[[gslb_pools]]`).
    #[serde(default)]
    pub gslb_pools: Vec<StandaloneGslbPoolConfig>,
}

impl Default for DnsConfig {
    fn default() -> Self {
        Self {
            mode: DnsMode::Standalone,
            workers: None,
            drain_timeout_secs: default_drain_timeout_secs(),
            log_level: default_log_level(),
            log_format: default_log_format(),
            listeners: DnsListenersConfig::default(),
            tls: DnsTlsConfig::default(),
            rrl: DnsRrlConfig::default(),
            forward: DnsForwardConfig::default(),
            observability: DnsObservabilityConfig::default(),
            limits: DnsLimitsConfig::default(),
            geo: DnsGeoConfig::default(),
            prober: DnsProberConfig::default(),
            cluster: None,
            kubernetes: None,
            zones: Vec::new(),
            gslb_pools: Vec::new(),
        }
    }
}

/// Network listener bind addresses for `nozdormu-dns`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DnsListenersConfig {
    /// `UDP` listener socket addresses (e.g. `["0.0.0.0:53"]`).
    #[serde(default)]
    pub udp: Vec<SocketAddr>,
    /// Number of `SO_REUSEPORT` `UDP` worker tasks per configured address.
    #[serde(default = "default_udp_workers")]
    pub udp_workers: usize,
    /// `TCP` listener socket addresses (e.g. `["0.0.0.0:53"]`).
    #[serde(default)]
    pub tcp: Vec<SocketAddr>,
    /// `DoT` (`TLS`) listener socket addresses (e.g. `["0.0.0.0:853"]`).
    #[serde(default)]
    pub dot: Vec<SocketAddr>,
    /// `DoH` (`HTTPS` `/dns-query`) listener socket addresses (e.g. `["0.0.0.0:443"]`).
    #[serde(default)]
    pub doh: Vec<SocketAddr>,
    /// Optional plaintext `HTTP` admin listener (`/metrics` and `/healthz`).
    #[serde(default)]
    pub admin: Option<SocketAddr>,
}

impl Default for DnsListenersConfig {
    fn default() -> Self {
        Self {
            udp: Vec::new(),
            udp_workers: default_udp_workers(),
            tcp: Vec::new(),
            dot: Vec::new(),
            doh: Vec::new(),
            admin: None,
        }
    }
}

/// Server `TLS` configuration for `DoT` and `DoH`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct DnsTlsConfig {
    #[doc = "Local Zilliax owner for a single resolver SAN group."]
    #[serde(default)]
    pub automatic: Option<DnsAutomaticTls>,
    /// When `true`, restrict `DoT` and `DoH` `TLS 1.3` key exchange strictly to `ML-KEM` groups.
    #[serde(default)]
    pub pqc_strict: bool,
    /// Configured `TLS` server identities (certificate chains + private keys).
    #[serde(default)]
    pub identities: Vec<DnsTlsIdentityEntry>,
}

#[doc = "One resolver identity shared by all local DoT and DoH listeners."]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DnsAutomaticTls {
    #[doc = "The explicit SAN set authorized by the operator."]
    pub names: Vec<String>,
    #[doc = "Persistent local credential directory."]
    #[serde(default = "default_tls_state_dir")]
    pub state_dir: PathBuf,
    #[doc = "Use DNS-01 when configured. Otherwise use the private resolver root."]
    #[serde(default)]
    pub acme: Option<zilliax::AcmeConfig>,
}

fn default_tls_state_dir() -> PathBuf {
    PathBuf::from(".zilliax-dns")
}

pub(crate) struct ResolverOwner<'a> {
    pub state_dir: &'a Path,
    pub service: zilliax::gateway::Service,
    pub resolver: Arc<HotReloadableCertResolver>,
}

impl DnsAutomaticTls {
    #[doc = "Compile and validate the resolver's issuance policy offline."]
    #[doc = "# Errors"]
    #[doc = "Rejects invalid identities, unavailable proof handlers and invalid trust settings."]
    pub fn service(&self) -> Result<zilliax::gateway::Service, DnsError> {
        if self.state_dir.as_os_str().is_empty() {
            return Err(DnsError::Config(
                "tls.automatic.state_dir must not be empty".into(),
            ));
        }
        let identity = zilliax::Identity::server(&self.names)?;
        let domain = if let Some(config) = &self.acme {
            if identity
                .names
                .iter()
                .any(|name| name.parse::<std::net::IpAddr>().is_ok())
                || !config.dns_hook.as_ref().is_some_and(|p| p.is_file())
            {
                return Err(DnsError::Config(
                    "automatic public DNS requires DNS names and an available DNS-01 hook".into(),
                ));
            }
            for root in [
                config.directory_root.as_deref(),
                config.certificate_root.as_deref(),
            ]
            .into_iter()
            .flatten()
            {
                zilliax::Trust::from_path(Some(root))?;
            }
            "resolver-acme"
        } else {
            "resolver"
        };
        Ok(zilliax::gateway::Service::new(
            "dns",
            domain,
            identity,
            self.acme.clone(),
        )?)
    }
}

/// Single `TLS` identity entry for `DoT` / `DoH` listeners.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct DnsTlsIdentityEntry {
    /// Path to `PEM` certificate chain file.
    #[serde(default)]
    pub cert_path: Option<PathBuf>,
    /// Path to `PEM` private key file.
    #[serde(default)]
    pub key_path: Option<PathBuf>,
    /// Inline `PEM` certificate chain.
    #[serde(default)]
    pub cert_pem: Option<String>,
    /// Inline `PEM` private key.
    #[serde(default)]
    pub key_pem: Option<String>,
    /// Optional `SNI` hostnames, wildcards, or `IP` addresses covered by this identity.
    #[serde(default)]
    pub subjects: Vec<String>,
    /// Whether this identity populates the fallback slot when `SNI` does not match.
    #[serde(default = "default_true")]
    pub is_fallback: bool,
}

impl DnsTlsIdentityEntry {
    /// Converts this config entry into a [`TlsIdentityConfig`], validating its fields.
    ///
    /// # Errors
    ///
    /// Returns [`DnsError::Config`] if the cert/key source is missing or mixed inconsistently.
    pub fn to_tls_identity(&self) -> Result<TlsIdentityConfig, DnsError> {
        let source = match (
            &self.cert_path,
            &self.key_path,
            &self.cert_pem,
            &self.key_pem,
        ) {
            (Some(cert_path), Some(key_path), None, None) => {
                if !cert_path.is_file() {
                    return Err(DnsError::Config(format!(
                        "TLS cert_path `{}` does not exist",
                        cert_path.display()
                    )));
                }
                if !key_path.is_file() {
                    return Err(DnsError::Config(format!(
                        "TLS key_path `{}` does not exist",
                        key_path.display()
                    )));
                }
                TlsKeySource::Files {
                    cert_path: cert_path.clone(),
                    key_path: key_path.clone(),
                }
            }
            (None, None, Some(cert_pem), Some(key_pem)) => TlsKeySource::Pem {
                cert_chain_pem: cert_pem.clone(),
                key_pem: SecretText::new(key_pem.as_str()),
            },
            _ => {
                return Err(DnsError::Config(
                    "each tls.identities entry must set either (cert_path, key_path) or (cert_pem, key_pem)"
                        .to_owned(),
                ));
            }
        };

        Ok(TlsIdentityConfig {
            source,
            subjects: self.subjects.clone(),
            is_fallback: self.is_fallback,
        })
    }
}

/// `UDP` Response Rate Limiting (`RRL`) settings.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct DnsRrlConfig {
    /// Enables or disables `RRL` on `UDP` responses.
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// Steady-state token refill rate per second per bucket.
    #[serde(default = "default_rrl_responses_per_sec")]
    pub responses_per_sec: u32,
    /// Maximum token bucket burst capacity.
    #[serde(default = "default_rrl_burst")]
    pub burst: u32,
    /// Slip ratio `N` (`1` out of `N` over-limit responses gets `TC=1` Slip; `0` drops all).
    #[serde(default = "default_rrl_slip_ratio")]
    pub slip_ratio: u32,
    /// `IPv4` subnet prefix length for `RRL` bucketing.
    #[serde(default = "default_rrl_ipv4_prefix")]
    pub ipv4_prefix_len: u8,
    /// `IPv6` subnet prefix length for `RRL` bucketing.
    #[serde(default = "default_rrl_ipv6_prefix")]
    pub ipv6_prefix_len: u8,
    /// Maximum tracked buckets per shard before eviction.
    #[serde(default = "default_rrl_max_entries")]
    pub max_entries_per_shard: usize,
}

impl Default for DnsRrlConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            responses_per_sec: default_rrl_responses_per_sec(),
            burst: default_rrl_burst(),
            slip_ratio: default_rrl_slip_ratio(),
            ipv4_prefix_len: default_rrl_ipv4_prefix(),
            ipv6_prefix_len: default_rrl_ipv6_prefix(),
            max_entries_per_shard: default_rrl_max_entries(),
        }
    }
}

impl From<DnsRrlConfig> for RrlConfig {
    fn from(c: DnsRrlConfig) -> Self {
        Self {
            enabled: c.enabled,
            responses_per_sec: c.responses_per_sec,
            burst: c.burst,
            slip_ratio: c.slip_ratio,
            ipv4_prefix_len: c.ipv4_prefix_len,
            ipv6_prefix_len: c.ipv6_prefix_len,
            max_entries_per_shard: c.max_entries_per_shard,
        }
    }
}

/// Connection concurrency and idle timeout limits.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct DnsLimitsConfig {
    /// Idle read timeout in seconds for `TCP` connections.
    #[serde(default = "default_idle_timeout_secs")]
    pub tcp_idle_timeout_secs: u64,
    /// Idle read timeout in seconds for `DoT` / `DoH` connections.
    #[serde(default = "default_idle_timeout_secs")]
    pub dot_idle_timeout_secs: u64,
    /// Maximum concurrent `TCP` connections.
    #[serde(default = "default_max_connections")]
    pub max_tcp_connections: usize,
    /// Maximum concurrent `DoT` connections.
    #[serde(default = "default_max_connections")]
    pub max_dot_connections: usize,
    /// Maximum concurrent `DoH` connections.
    #[serde(default = "default_max_connections")]
    pub max_doh_connections: usize,
    /// Maximum `DoH` body/query payload size in bytes (`1..=65536`).
    #[serde(default = "default_doh_max_body_bytes")]
    pub doh_max_body_bytes: usize,
}

impl Default for DnsLimitsConfig {
    fn default() -> Self {
        Self {
            tcp_idle_timeout_secs: default_idle_timeout_secs(),
            dot_idle_timeout_secs: default_idle_timeout_secs(),
            max_tcp_connections: default_max_connections(),
            max_dot_connections: default_max_connections(),
            max_doh_connections: default_max_connections(),
            doh_max_body_bytes: default_doh_max_body_bytes(),
        }
    }
}

/// `GeoIP` database and custom `CIDR`/`ASN` override configuration (`[geo]`).
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
pub struct DnsGeoConfig {
    /// Optional path to a MaxMind `.mmdb` v2 database file.
    #[serde(default)]
    pub mmdb_path: Option<PathBuf>,
    /// Standalone custom `CIDR` / `ASN` geo-routing overrides (`[[geo.overrides]]`).
    #[serde(default)]
    pub overrides: Vec<StandaloneGeoOverride>,
}

/// Custom `CIDR` / `ASN` override rule in standalone `TOML`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct StandaloneGeoOverride {
    /// Unique override rule identifier.
    pub id: String,
    /// `IPv4` or `IPv6` `CIDR` prefix (e.g. `"203.0.113.0/24"` or `"2001:db8::/32"`).
    pub cidr: String,
    /// Optional ISO 3166-1 alpha-2 country code.
    #[serde(default)]
    pub country: Option<String>,
    /// Optional region/province code.
    #[serde(default)]
    pub region: Option<String>,
    /// Optional Autonomous System Number.
    #[serde(default)]
    pub asn: Option<u32>,
    /// Optional `ISP` / view tag.
    #[serde(default)]
    pub isp_tag: Option<String>,
    /// Optional latitude in degrees.
    #[serde(default)]
    pub lat: Option<f64>,
    /// Optional longitude in degrees.
    #[serde(default)]
    pub lon: Option<f64>,
    /// Optional latitude scaled by `1e7` degrees.
    #[serde(default)]
    pub lat_e7: Option<i32>,
    /// Optional longitude scaled by `1e7` degrees.
    #[serde(default)]
    pub lon_e7: Option<i32>,
}

impl StandaloneGeoOverride {
    /// Converts this standalone override into a protocol [`GeoOverrideRule`].
    #[must_use]
    pub fn to_proto(&self) -> GeoOverrideRule {
        let (lat_from_deg, lon_from_deg) = match (self.lat, self.lon) {
            (Some(lat), Some(lon)) => {
                let (la, lo) = GslbEndpoint::from_degrees(lat, lon);
                (Some(la), Some(lo))
            }
            (Some(lat), None) => {
                let (la, _) = GslbEndpoint::from_degrees(lat, 0.0);
                (Some(la), None)
            }
            (None, Some(lon)) => {
                let (_, lo) = GslbEndpoint::from_degrees(0.0, lon);
                (None, Some(lo))
            }
            (None, None) => (None, None),
        };
        GeoOverrideRule {
            id: self.id.clone(),
            cidr: self.cidr.clone(),
            country: self.country.clone(),
            region: self.region.clone(),
            asn: self.asn,
            isp_tag: self.isp_tag.clone(),
            lat_e7: self.lat_e7.or(lat_from_deg),
            lon_e7: self.lon_e7.or(lon_from_deg),
        }
    }
}

/// Background active `VIP` prober configuration (`[prober]`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct DnsProberConfig {
    /// Enables the background [`ActiveVipProber`](nozdormu_dns_gslb::ActiveVipProber).
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// Optional probe interval override in milliseconds.
    #[serde(default)]
    pub interval_ms: Option<u64>,
    /// Optional per-probe `TCP` timeout override in milliseconds.
    #[serde(default)]
    pub timeout_ms: Option<u64>,
}

impl Default for DnsProberConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            interval_ms: None,
            timeout_ms: None,
        }
    }
}

impl DnsProberConfig {
    /// Converts to [`ActiveVipProberConfig`].
    #[must_use]
    pub fn to_prober_config(&self) -> ActiveVipProberConfig {
        ActiveVipProberConfig {
            interval_override: self.interval_ms.map(Duration::from_millis),
            timeout_override: self.timeout_ms.map(Duration::from_millis),
        }
    }
}

/// Cluster-mode control-plane connection and identity configuration (`[cluster]`).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct DnsClusterConfig {
    /// Unique `DNS` node identifier matching the enrolled certificate `SAN`.
    pub node_id: String,
    #[doc = "Private directory for credential generations and encrypted snapshots."]
    pub state_dir: PathBuf,
    /// Control-plane enrollment endpoint `URL` (e.g. `"https://127.0.0.1:9443"`).
    pub enroll_url: String,
    /// Control-plane `mTLS` `WatchHub` endpoint `URL` (e.g. `"https://127.0.0.1:9444"`).
    pub watch_url: String,
    /// Optional single-use join token for cold enrollment.
    #[serde(default)]
    pub join_token: Option<String>,
    /// Optional path to a file containing the single-use join token.
    #[serde(default)]
    pub join_token_path: Option<PathBuf>,
    /// Optional inline `PEM` `CA` bundle used to verify `enroll_url`.
    #[serde(default)]
    pub ctrl_ca_pem: Option<String>,
    /// Optional file path to a `PEM` `CA` bundle used to verify `enroll_url`.
    #[serde(default)]
    pub ctrl_ca_path: Option<PathBuf>,
    /// Optional explicit path for `NOZKEMK1` `dns_snapshot.key`.
    #[serde(default)]
    pub snapshot_key_path: Option<PathBuf>,
    /// Periodic `Heartbeat` interval in milliseconds.
    #[serde(default = "default_heartbeat_interval_ms")]
    pub heartbeat_interval_ms: u64,
    /// Initial exponential backoff delay in milliseconds when reconnecting to `WatchHub`.
    #[serde(default = "default_reconnect_base_delay_ms")]
    pub reconnect_base_delay_ms: u64,
    /// Maximum exponential backoff delay in milliseconds when reconnecting to `WatchHub`.
    #[serde(default = "default_reconnect_max_delay_ms")]
    pub reconnect_max_delay_ms: u64,
}

impl DnsClusterConfig {
    /// Validates cluster settings and converts to [`DnsAgentConfig`].
    ///
    /// # Errors
    ///
    /// Returns [`DnsError::Config`] if required fields are empty.
    pub fn to_agent_config(&self) -> Result<DnsAgentConfig, DnsError> {
        if self.node_id.trim().is_empty() {
            return Err(DnsError::Config(
                "`cluster.node_id` must not be empty".to_owned(),
            ));
        }
        if self.state_dir.as_os_str().is_empty() {
            return Err(DnsError::Config(
                "`cluster.state_dir` must not be empty".to_owned(),
            ));
        }
        if self.enroll_url.trim().is_empty() {
            return Err(DnsError::Config(
                "`cluster.enroll_url` must not be empty".to_owned(),
            ));
        }
        if self.watch_url.trim().is_empty() {
            return Err(DnsError::Config(
                "`cluster.watch_url` must not be empty".to_owned(),
            ));
        }

        let mut agent = DnsAgentConfig::new(
            NodeId::new(self.node_id.trim()),
            self.state_dir.clone(),
            self.enroll_url.trim(),
            self.watch_url.trim(),
        );
        agent.join_token.clone_from(&self.join_token);
        agent.join_token_path.clone_from(&self.join_token_path);
        agent.ctrl_ca_pem.clone_from(&self.ctrl_ca_pem);
        agent.ctrl_ca_path.clone_from(&self.ctrl_ca_path);
        agent.snapshot_key_path.clone_from(&self.snapshot_key_path);
        agent.heartbeat_interval = Duration::from_millis(self.heartbeat_interval_ms.max(100));
        agent.reconnect_base_delay = Duration::from_millis(self.reconnect_base_delay_ms.max(50));
        agent.reconnect_max_delay = Duration::from_millis(self.reconnect_max_delay_ms.max(100));
        Ok(agent)
    }
}

/// Standalone authoritative zone configuration (`[[zones]]`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StandaloneZoneConfig {
    /// Optional unique zone identifier (defaults to `origin`).
    #[serde(default)]
    pub id: Option<String>,
    /// Authoritative zone origin (e.g. `"example.com"`).
    pub origin: String,
    /// Primary authoritative nameserver hostname for `SOA` `MNAME`.
    pub primary_ns: String,
    /// Administrator mailbox in `DNS` `RNAME` format for `SOA`.
    pub admin_mbox: String,
    /// `SOA` serial number.
    #[serde(default = "default_soa_serial")]
    pub soa_serial: u32,
    /// `SOA` refresh interval in seconds.
    #[serde(default = "default_soa_refresh_secs")]
    pub refresh_secs: u32,
    /// `SOA` retry interval in seconds.
    #[serde(default = "default_soa_retry_secs")]
    pub retry_secs: u32,
    /// `SOA` expire limit in seconds.
    #[serde(default = "default_soa_expire_secs")]
    pub expire_secs: u32,
    /// `SOA` minimum / negative caching `TTL` in seconds.
    #[serde(default = "default_soa_min_ttl_secs")]
    pub minimum_ttl_secs: u32,
    /// Authoritative apex `NS` hostnames.
    #[serde(default)]
    pub ns_records: Vec<String>,
    /// Enables online `ECDSAP256SHA256` `DNSSEC` signing for this zone.
    #[serde(default)]
    pub dnssec_enabled: bool,
    /// Path to `ECDSAP256SHA256` `KSK` `PKCS#8` private key file (`DER` or `PEM`).
    #[serde(default)]
    pub ksk_key_path: Option<PathBuf>,
    /// Path to `ECDSAP256SHA256` `ZSK` `PKCS#8` private key file (`DER` or `PEM`).
    #[serde(default)]
    pub zsk_key_path: Option<PathBuf>,
    /// Whether this zone is active.
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// Authoritative records belonging to this zone.
    #[serde(default)]
    pub records: Vec<StandaloneRecordConfig>,
}

/// Standalone authoritative resource record (`[[zones.records]]`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StandaloneRecordConfig {
    /// Optional record identifier (auto-assigned if omitted).
    #[serde(default)]
    pub id: Option<String>,
    /// Owner name (`"@"`, `"*"`, `"www"`, or `FQDN`).
    pub name: String,
    /// Record `TTL` in seconds.
    #[serde(default = "default_record_ttl")]
    pub ttl: u32,
    /// Optional geo-view tag.
    #[serde(default)]
    pub geo_view: Option<String>,
    /// Optional `ASN` filter list.
    #[serde(default)]
    pub asn_filter: Vec<u32>,
    /// Whether this record is enabled.
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// Typed record payload.
    #[serde(flatten)]
    pub data: StandaloneRecordData,
}

/// Typed standalone `DNS` record payload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type")]
pub enum StandaloneRecordData {
    /// `IPv4` address (`A`).
    #[serde(rename = "a", alias = "A")]
    A {
        /// `IPv4` address.
        ip: Ipv4Addr,
    },
    /// `IPv6` address (`AAAA`).
    #[serde(rename = "aaaa", alias = "AAAA")]
    Aaaa {
        /// `IPv6` address.
        ip: Ipv6Addr,
    },
    /// Canonical name alias (`CNAME`).
    #[serde(rename = "cname", alias = "CNAME")]
    Cname {
        /// Target domain name.
        target: String,
    },
    /// Text strings (`TXT`).
    #[serde(rename = "txt", alias = "TXT")]
    Txt {
        /// `TXT` character strings.
        values: Vec<String>,
    },
    /// Nameserver delegation (`NS`).
    #[serde(rename = "ns", alias = "NS")]
    Ns {
        /// Nameserver hostname.
        target: String,
    },
    /// Mail exchange (`MX`).
    #[serde(rename = "mx", alias = "MX")]
    Mx {
        /// Preference value.
        preference: u16,
        /// Mail exchanger hostname.
        exchange: String,
    },
    /// Service locator (`SRV`).
    #[serde(rename = "srv", alias = "SRV")]
    Srv {
        /// Priority value.
        priority: u16,
        /// Weight value.
        weight: u16,
        /// Port number.
        port: u16,
        /// Target hostname.
        target: String,
    },
    /// Certification Authority Authorization (`CAA`).
    #[serde(rename = "caa", alias = "CAA")]
    Caa {
        /// Flags byte.
        flags: u8,
        /// Property tag.
        tag: String,
        /// Property value.
        value: String,
    },
    /// `HTTPS` service binding (`RFC 9460`).
    #[serde(rename = "https", alias = "HTTPS")]
    Https {
        /// Priority (`0` alias mode, `>= 1` service mode).
        priority: u16,
        /// Target hostname (defaults to `"."`).
        #[serde(default = "default_https_target")]
        target: String,
        /// Advertised `ALPN` protocol list.
        #[serde(default)]
        alpn: Vec<String>,
        /// Optional alternative port.
        #[serde(default)]
        port: Option<u16>,
        /// Optional `IPv4` address hints.
        #[serde(default)]
        ipv4_hints: Vec<Ipv4Addr>,
        /// Optional `IPv6` address hints.
        #[serde(default)]
        ipv6_hints: Vec<Ipv6Addr>,
    },
    /// Zone-apex flattening `ALIAS` record.
    #[serde(rename = "alias", alias = "ALIAS")]
    Alias {
        /// Optional static target name flattened in-engine.
        #[serde(default)]
        target_name: Option<String>,
        /// Optional `GSLB` pool identifier flattened to `A`/`AAAA`/`HTTPS`.
        #[serde(default)]
        gslb_pool_id: Option<String>,
    },
    /// Dynamic `GSLB` pool record.
    #[serde(rename = "gslb_pool", alias = "GSLB_POOL")]
    GslbPool {
        /// Target `GSLB` pool identifier.
        pool_id: String,
        /// Synthesize `HTTPS` (`Type 65`) records from pool `VIP`s.
        #[serde(default = "default_true")]
        synthesize_https: bool,
        /// `ALPN` list included in synthesized `HTTPS` records.
        #[serde(default)]
        https_alpn: Vec<String>,
        /// Optional port included in synthesized `HTTPS` records.
        #[serde(default)]
        https_port: Option<u16>,
    },
}

impl From<&StandaloneRecordData> for DnsRecordData {
    fn from(data: &StandaloneRecordData) -> Self {
        match data {
            StandaloneRecordData::A { ip } => Self::A(*ip),
            StandaloneRecordData::Aaaa { ip } => Self::AAAA(*ip),
            StandaloneRecordData::Cname { target } => Self::CNAME(target.clone()),
            StandaloneRecordData::Txt { values } => Self::TXT(values.clone()),
            StandaloneRecordData::Ns { target } => Self::NS(target.clone()),
            StandaloneRecordData::Mx {
                preference,
                exchange,
            } => Self::MX {
                preference: *preference,
                exchange: exchange.clone(),
            },
            StandaloneRecordData::Srv {
                priority,
                weight,
                port,
                target,
            } => Self::SRV {
                priority: *priority,
                weight: *weight,
                port: *port,
                target: target.clone(),
            },
            StandaloneRecordData::Caa { flags, tag, value } => Self::CAA {
                flags: *flags,
                tag: tag.clone(),
                value: value.clone(),
            },
            StandaloneRecordData::Https {
                priority,
                target,
                alpn,
                port,
                ipv4_hints,
                ipv6_hints,
            } => Self::HTTPS {
                priority: *priority,
                target: target.clone(),
                alpn: alpn.clone(),
                port: *port,
                ipv4_hints: ipv4_hints.clone(),
                ipv6_hints: ipv6_hints.clone(),
            },
            StandaloneRecordData::Alias {
                target_name,
                gslb_pool_id,
            } => Self::Alias {
                target_name: target_name.clone(),
                gslb_pool_id: gslb_pool_id.as_deref().map(GslbPoolId::new),
            },
            StandaloneRecordData::GslbPool {
                pool_id,
                synthesize_https,
                https_alpn,
                https_port,
            } => Self::GslbPool {
                pool_id: GslbPoolId::new(pool_id),
                synthesize_https: *synthesize_https,
                https_alpn: https_alpn.clone(),
                https_port: *https_port,
            },
        }
    }
}

/// Standalone `GSLB` routing pool configuration (`[[gslb_pools]]`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct StandaloneGslbPoolConfig {
    /// Unique `GSLB` pool identifier.
    pub id: String,
    /// Candidate `VIP` endpoints in this pool.
    pub endpoints: Vec<StandaloneGslbEndpointConfig>,
    /// Optional fallback pool identifier.
    #[serde(default)]
    pub backup_pool_id: Option<String>,
    /// Maximum answers returned per query.
    #[serde(default = "default_gslb_max_answers")]
    pub max_answers: usize,
    /// Healthy answer `TTL` in seconds.
    #[serde(default = "default_gslb_ttl_secs")]
    pub ttl_secs: u32,
    /// Capacity overload threshold in basis points.
    #[serde(default = "default_gslb_overload_bps")]
    pub overload_threshold_bps: u32,
    /// `5xx` error-rate circuit-breaker threshold in basis points.
    #[serde(default = "default_gslb_error_5xx_bps")]
    pub error_5xx_threshold_bps: u32,
    /// Active `VIP` health check settings.
    #[serde(default)]
    pub health_check: StandaloneGslbHealthCheckConfig,
    /// Fail open with enabled endpoints if primary and backup pools fail.
    #[serde(default = "default_true")]
    pub fail_open: bool,
}

/// Standalone `GSLB` endpoint configuration.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct StandaloneGslbEndpointConfig {
    /// Endpoint identifier within the pool.
    pub id: String,
    /// Optional `IPv4` address.
    #[serde(default)]
    pub ipv4: Option<Ipv4Addr>,
    /// Optional `IPv6` address.
    #[serde(default)]
    pub ipv6: Option<Ipv6Addr>,
    /// Optional ISO 3166-1 alpha-2 country code.
    #[serde(default)]
    pub country: Option<String>,
    /// Optional state/province code.
    #[serde(default)]
    pub region: Option<String>,
    /// Latitude in degrees.
    #[serde(default)]
    pub lat: Option<f64>,
    /// Longitude in degrees.
    #[serde(default)]
    pub lon: Option<f64>,
    /// Latitude scaled by `1e7` degrees.
    #[serde(default)]
    pub lat_e7: Option<i32>,
    /// Longitude scaled by `1e7` degrees.
    #[serde(default)]
    pub lon_e7: Option<i32>,
    /// Preferred client `ASN`s.
    #[serde(default)]
    pub asns: Vec<u32>,
    /// Preferred `ISP` / view tags.
    #[serde(default)]
    pub isp_tags: Vec<String>,
    /// Scheduling weight (`>= 1`).
    #[serde(default = "default_weight")]
    pub weight: u32,
    /// Maximum concurrent connection capacity.
    #[serde(default)]
    pub max_conns: u64,
    /// Optional `TCP` probe port.
    #[serde(default)]
    pub probe_port: Option<u16>,
    /// Whether active `VIP` probing uses `TLS`.
    #[serde(default)]
    pub probe_tls: bool,
    /// Whether this endpoint is administratively enabled.
    #[serde(default = "default_true")]
    pub enabled: bool,
}

impl StandaloneGslbEndpointConfig {
    /// Converts to a protocol [`GslbEndpoint`].
    #[must_use]
    pub fn to_proto(&self) -> GslbEndpoint {
        let (deg_lat_e7, deg_lon_e7) =
            GslbEndpoint::from_degrees(self.lat.unwrap_or(0.0), self.lon.unwrap_or(0.0));
        GslbEndpoint {
            id: self.id.clone(),
            ipv4: self.ipv4,
            ipv6: self.ipv6,
            node_id: None,
            country: self.country.clone(),
            region: self.region.clone(),
            lat_e7: self.lat_e7.unwrap_or(deg_lat_e7),
            lon_e7: self.lon_e7.unwrap_or(deg_lon_e7),
            asns: self.asns.clone(),
            isp_tags: self.isp_tags.clone(),
            weight: self.weight.max(1),
            max_conns: self.max_conns,
            probe_port: self.probe_port,
            probe_tls: self.probe_tls,
            enabled: self.enabled,
        }
    }
}

/// Standalone `GSLB` health check configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StandaloneGslbHealthCheckConfig {
    /// Enables active `TCP` `VIP` probing.
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// Probe interval in seconds.
    #[serde(default = "default_hc_interval_secs")]
    pub interval_secs: u64,
    /// Per-probe timeout in seconds.
    #[serde(default = "default_hc_timeout_secs")]
    pub timeout_secs: u64,
    /// Consecutive failures before marking unhealthy.
    #[serde(default = "default_hc_unhealthy")]
    pub unhealthy_threshold: u32,
    /// Consecutive successes before marking healthy.
    #[serde(default = "default_hc_healthy")]
    pub healthy_threshold: u32,
}

impl Default for StandaloneGslbHealthCheckConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            interval_secs: default_hc_interval_secs(),
            timeout_secs: default_hc_timeout_secs(),
            unhealthy_threshold: default_hc_unhealthy(),
            healthy_threshold: default_hc_healthy(),
        }
    }
}

impl DnsConfig {
    /// Loads and parses a [`DnsConfig`] from a `TOML` file on disk.
    ///
    /// # Errors
    ///
    /// Returns [`DnsError::IoPath`] or [`DnsError::Toml`] if reading or parsing fails.
    pub fn from_toml_file(path: &Path) -> Result<Self, DnsError> {
        let raw = fs::read_to_string(path).map_err(|source| DnsError::IoPath {
            path: path.to_path_buf(),
            source,
        })?;
        Self::from_toml_str(&raw)
    }

    /// Parses a [`DnsConfig`] from a `TOML` string.
    ///
    /// # Errors
    ///
    /// Returns [`DnsError::Toml`] on syntax errors.
    pub fn from_toml_str(raw: &str) -> Result<Self, DnsError> {
        Ok(toml::from_str(raw)?)
    }

    /// Builds the [`DnsServerConfig`] without binding sockets.
    ///
    /// # Errors
    ///
    /// Returns [`DnsError`] if any `TLS` identity or server parameter is invalid.
    pub fn to_server_config(&self) -> Result<DnsServerConfig, DnsError> {
        self.server_plan().map(|(server, _)| server)
    }

    pub(crate) fn server_plan(
        &self,
    ) -> Result<(DnsServerConfig, Option<ResolverOwner<'_>>), DnsError> {
        let service = if let Some(automatic) = &self.tls.automatic {
            if !self.tls.identities.is_empty()
                || (self.listeners.dot.is_empty() && self.listeners.doh.is_empty())
            {
                return Err(DnsError::Config("tls.automatic requires an encrypted listener and exclusive certificate ownership".into()));
            }
            Some(ResolverOwner {
                state_dir: &automatic.state_dir,
                service: automatic.service()?,
                resolver: Arc::new(HotReloadableCertResolver::pending(self.tls.pqc_strict)),
            })
        } else {
            None
        };
        let mut tls_identities = Vec::with_capacity(self.tls.identities.len());
        for entry in &self.tls.identities {
            tls_identities.push(entry.to_tls_identity()?);
        }

        let cfg = DnsServerConfig {
            udp_addrs: self.listeners.udp.clone(),
            udp_workers: self.listeners.udp_workers,
            tcp_addrs: self.listeners.tcp.clone(),
            dot_addrs: self.listeners.dot.clone(),
            doh_addrs: self.listeners.doh.clone(),
            admin_addr: self.listeners.admin,
            tls_identities,
            tls_resolver: service.as_ref().map(|owner| owner.resolver.clone()),
            pqc_strict: self.tls.pqc_strict,
            rrl: self.rrl.into(),
            forward: self.forward.to_forward_config()?,
            observability: self.observability.to_server_config(),
            k8s_metrics_provider: None,
            readiness_gate: None,
            tcp_idle_timeout: Duration::from_secs(self.limits.tcp_idle_timeout_secs.max(1)),
            dot_idle_timeout: Duration::from_secs(self.limits.dot_idle_timeout_secs.max(1)),
            max_tcp_connections: self.limits.max_tcp_connections,
            max_dot_connections: self.limits.max_dot_connections,
            max_doh_connections: self.limits.max_doh_connections,
            doh_max_body_bytes: self.limits.doh_max_body_bytes,
            drain_timeout: Duration::from_secs(self.drain_timeout_secs.max(1)),
            ..DnsServerConfig::default()
        };
        cfg.validate()?;
        Ok((cfg, service))
    }

    /// Compiles standalone zones, records, `GSLB` pools, `DNSSEC` `PKCS#8` keys, and geo
    /// overrides into a [`DnsClusterSnapshot`].
    ///
    /// # Errors
    ///
    /// Returns [`DnsError`] if any `DNSSEC` key file is missing or malformed or if standalone
    /// zone definitions are invalid.
    pub fn build_standalone_snapshot(&self) -> Result<DnsClusterSnapshot, DnsError> {
        let tenant_id = TenantId::new(default_tenant_id());
        let mut zones = Vec::with_capacity(self.zones.len());
        let mut records = Vec::new();
        let mut dnssec_keys = Vec::new();

        for z in &self.zones {
            compile_standalone_zone(z, &tenant_id, &mut zones, &mut records, &mut dnssec_keys)?;
        }

        let gslb_pools = self
            .gslb_pools
            .iter()
            .map(|pool| compile_standalone_pool(pool, &tenant_id))
            .collect();

        let geo_overrides = self
            .geo
            .overrides
            .iter()
            .map(StandaloneGeoOverride::to_proto)
            .collect();

        Ok(DnsClusterSnapshot {
            revision: Revision::ZERO,
            zones,
            records,
            gslb_pools,
            dnssec_keys,
            geo_overrides,
            health: None,
        })
    }

    /// Fully validates the configuration (including `--check-config`), verifying server listener
    /// options, `MMDB` loading if configured, `Cluster` section or `Standalone` zone compilation.
    ///
    /// # Errors
    ///
    /// Returns [`DnsError`] if any configuration field, key file, `.mmdb`, or zone is invalid.
    pub fn validate_check(&self) -> Result<(), DnsError> {
        if !crate::logging::is_valid_log_format(&self.log_format) {
            return Err(DnsError::Config(format!(
                "invalid log_format `{}` (expected \"text\" or \"json\")",
                self.log_format
            )));
        }
        let server = self.to_server_config()?;
        if !server.tls_identities.is_empty() {
            HotReloadableCertResolver::new(&server.tls_identities, server.pqc_strict)?;
        }
        let geo = std::sync::Arc::new(if let Some(mmdb_path) = &self.geo.mmdb_path {
            nozdormu_dns_geo::GeoEngine::open_mmdb(mmdb_path)?
        } else {
            nozdormu_dns_geo::GeoEngine::new()
        });

        match self.mode {
            DnsMode::Standalone => {
                let snapshot = self.build_standalone_snapshot()?;
                let _ = nozdormu_dns_gslb::AuthoritativeEngine::from_snapshot(geo, snapshot)?;
            }
            DnsMode::Cluster => {
                let cluster = self.cluster.as_ref().ok_or_else(|| {
                    DnsError::Config("`[cluster]` section is required in cluster mode".to_owned())
                })?;
                let _ = cluster.to_agent_config()?;
            }
            DnsMode::Kubernetes => {}
        }
        Ok(())
    }
}

fn compile_standalone_zone(
    z: &StandaloneZoneConfig,
    tenant_id: &TenantId,
    zones: &mut Vec<DnsZoneConfig>,
    records: &mut Vec<DnsRecordConfig>,
    dnssec_keys: &mut Vec<EdgeDnssecKeyMaterial>,
) -> Result<(), DnsError> {
    let zone_id = DnsZoneId::new(
        z.id.as_deref()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or(&z.origin),
    );
    zones.push(DnsZoneConfig {
        id: zone_id.clone(),
        tenant_id: tenant_id.clone(),
        origin: z.origin.clone(),
        primary_ns: z.primary_ns.clone(),
        admin_mbox: z.admin_mbox.clone(),
        soa_serial: z.soa_serial,
        refresh_secs: z.refresh_secs,
        retry_secs: z.retry_secs,
        expire_secs: z.expire_secs,
        minimum_ttl_secs: z.minimum_ttl_secs,
        ns_records: z.ns_records.clone(),
        dnssec_enabled: z.dnssec_enabled,
        enabled: z.enabled,
    });

    if z.dnssec_enabled {
        let Some(ksk_path) = &z.ksk_key_path else {
            return Err(DnsError::Config(format!(
                "zone `{}` enables dnssec_enabled=true without ksk_key_path",
                z.origin
            )));
        };
        let Some(zsk_path) = &z.zsk_key_path else {
            return Err(DnsError::Config(format!(
                "zone `{}` enables dnssec_enabled=true without zsk_key_path",
                z.origin
            )));
        };
        dnssec_keys.push(load_pkcs8_dnssec_key(&zone_id, true, ksk_path)?);
        dnssec_keys.push(load_pkcs8_dnssec_key(&zone_id, false, zsk_path)?);
    }

    for (idx, rec) in z.records.iter().enumerate() {
        let rec_id = rec
            .id
            .clone()
            .unwrap_or_else(|| format!("{}:rec:{idx}", zone_id.as_str()));
        records.push(DnsRecordConfig {
            id: DnsRecordId::new(rec_id),
            zone_id: zone_id.clone(),
            tenant_id: tenant_id.clone(),
            name: rec.name.clone(),
            ttl: rec.ttl,
            geo_view: rec.geo_view.clone(),
            asn_filter: rec.asn_filter.clone(),
            enabled: rec.enabled,
            data: DnsRecordData::from(&rec.data),
        });
    }
    Ok(())
}

fn compile_standalone_pool(
    pool: &StandaloneGslbPoolConfig,
    tenant_id: &TenantId,
) -> GslbPoolConfig {
    GslbPoolConfig {
        id: GslbPoolId::new(&pool.id),
        tenant_id: tenant_id.clone(),
        endpoints: pool
            .endpoints
            .iter()
            .map(StandaloneGslbEndpointConfig::to_proto)
            .collect(),
        backup_pool_id: pool.backup_pool_id.as_deref().map(GslbPoolId::new),
        max_answers: pool.max_answers,
        ttl_secs: pool.ttl_secs,
        overload_threshold_bps: pool.overload_threshold_bps,
        error_5xx_threshold_bps: pool.error_5xx_threshold_bps,
        health_check: HealthCheckConfig {
            enabled: pool.health_check.enabled,
            path: default_hc_path(),
            interval_secs: pool.health_check.interval_secs,
            timeout_secs: pool.health_check.timeout_secs,
            unhealthy_threshold: pool.health_check.unhealthy_threshold,
            healthy_threshold: pool.health_check.healthy_threshold,
            expected_statuses: vec![200],
        },
        fail_open: pool.fail_open,
    }
}

fn load_pkcs8_dnssec_key(
    zone_id: &DnsZoneId,
    is_ksk: bool,
    path: &Path,
) -> Result<EdgeDnssecKeyMaterial, DnsError> {
    let raw = Zeroizing::new(fs::read(path).map_err(|source| DnsError::IoPath {
        path: path.to_path_buf(),
        source,
    })?);
    let pkcs8_der: Zeroizing<Vec<u8>> = if raw.starts_with(b"-----BEGIN ") {
        let key_der = PrivateKeyDer::from_pem_slice(&raw).map_err(|e| {
            DnsError::Config(format!(
                "invalid PEM private key in `{}`: {e}",
                path.display()
            ))
        })?;
        Zeroizing::new(key_der.secret_der().to_vec())
    } else {
        raw
    };

    let pair = DnssecKeyPair::from_pkcs8_der(&pkcs8_der)?;
    let flags = if is_ksk {
        DNSKEY_FLAGS_KSK
    } else {
        DNSKEY_FLAGS_ZSK
    };
    let dnskey = pair.to_dnskey(flags)?;
    let dnskey_rdata = dnskey_wire_rdata(&dnskey);
    let key_tag = compute_key_tag(&dnskey_rdata);
    let key_id = nozdormu_proto::DnssecKeyMaterial::format_key_id(zone_id, is_ksk, key_tag);

    Ok(EdgeDnssecKeyMaterial {
        key_id,
        zone_id: zone_id.clone(),
        key_tag,
        algorithm: DNSSEC_ALG_ECDSAP256SHA256,
        is_ksk,
        active: true,
        dnskey_rdata,
        private_key_pkcs8_der: SecretBytes::new(pkcs8_der.to_vec()),
    })
}
