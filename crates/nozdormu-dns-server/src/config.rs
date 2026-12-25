//! Configuration for [`crate::DnsServer`].

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::time::Duration;

use crate::cookie::DnsCookieConfig;
use crate::diag::{K8sMetricsProvider, ObservabilityConfig};
use crate::error::ServerError;
use crate::forward::ForwardConfig;
use crate::rrl::RrlConfig;
use crate::tls::{HotReloadableCertResolver, TlsIdentityConfig};

/// Default maximum `DoH` (`RFC 8484`) request payload length (`64 KiB`).
pub const DEFAULT_DOH_MAX_BODY_BYTES: usize = 65_536;

/// Default `SO_RCVBUF` / `SO_SNDBUF` target size requested on `UDP` worker sockets (`4 MiB`).
pub const DEFAULT_UDP_SOCKET_BUFFER_BYTES: usize = 4 * 1024 * 1024;

/// Complete configuration for [`crate::DnsServer`].
#[derive(Clone)]
pub struct DnsServerConfig {
    /// `UDP` listener socket addresses.
    pub udp_addrs: Vec<SocketAddr>,
    /// Number of `SO_REUSEPORT` `UDP` worker tasks bound per configured `UDP` address.
    pub udp_workers: usize,
    /// Target `SO_RCVBUF` kernel socket receive buffer size in bytes per `UDP` worker (`0` keeps OS default).
    pub udp_recv_buffer_bytes: usize,
    /// Target `SO_SNDBUF` kernel socket send buffer size in bytes per `UDP` worker (`0` keeps OS default).
    pub udp_send_buffer_bytes: usize,
    /// `TCP` listener socket addresses (`SO_REUSEPORT`).
    pub tcp_addrs: Vec<SocketAddr>,
    /// `DNS` over `TLS` (`DoT`, port `853`) listener addresses.
    pub dot_addrs: Vec<SocketAddr>,
    /// `DNS` over `HTTPS` (`DoH`, port `443`, `/dns-query`) listener addresses.
    pub doh_addrs: Vec<SocketAddr>,
    /// Optional plaintext `HTTP` admin listener address serving `/metrics` and `/healthz`.
    pub admin_addr: Option<SocketAddr>,
    /// Server `TLS` identities (certificate chain + private key) for `DoT` and `DoH`.
    pub tls_identities: Vec<TlsIdentityConfig>,
    /// Optional externally constructed [`HotReloadableCertResolver`] (overrides `tls_identities`
    /// when provided).
    pub tls_resolver: Option<Arc<HotReloadableCertResolver>>,
    /// When `true`, `DoT` and `DoH` only negotiate post-quantum/hybrid `ML-KEM` key exchange
    /// groups over `TLS 1.3` (`X25519MLKEM768`, `SECP256R1MLKEM768`, `MLKEM1024`, `MLKEM768`).
    pub pqc_strict: bool,
    /// `UDP` Response Rate Limiting (`RRL`) settings.
    pub rrl: RrlConfig,
    /// `RFC 7873` / `RFC 9018` `DNS` Server Cookie settings.
    pub cookies: DnsCookieConfig,
    /// Recursive upstream forwarding and sharded TTL cache configuration.
    pub forward: ForwardConfig,
    /// Observability, `CoreDNS` compatibility, slow-query logging, and ring buffer settings.
    pub observability: ObservabilityConfig,
    /// Optional callback supplying Kubernetes Watch health metrics on `/metrics` scrape.
    pub k8s_metrics_provider: Option<K8sMetricsProvider>,
    /// Optional external readiness flag exposed by `GET /readyz` (e.g. K8s initial sync).
    pub readiness_gate: Option<Arc<AtomicBool>>,
    /// Idle read timeout for `TCP` DNS connections.
    pub tcp_idle_timeout: Duration,
    /// Idle read timeout for `DoT` connections.
    pub dot_idle_timeout: Duration,
    /// Maximum concurrent `TCP` DNS connections.
    pub max_tcp_connections: usize,
    /// Maximum concurrent `DoT` connections.
    pub max_dot_connections: usize,
    /// Maximum concurrent `DoH` connections.
    pub max_doh_connections: usize,
    /// Maximum `DoH` request body / decoded `dns=` query size in bytes (default `64 KiB`).
    pub doh_max_body_bytes: usize,
    /// Default graceful drain timeout used when dropping or calling [`crate::DnsServerHandle::shutdown`].
    pub drain_timeout: Duration,
}

impl std::fmt::Debug for DnsServerConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DnsServerConfig")
            .field("udp_addrs", &self.udp_addrs)
            .field("tcp_addrs", &self.tcp_addrs)
            .field("dot_addrs", &self.dot_addrs)
            .field("doh_addrs", &self.doh_addrs)
            .field("admin_addr", &self.admin_addr)
            .field("observability", &self.observability)
            .finish_non_exhaustive()
    }
}

impl Default for DnsServerConfig {
    fn default() -> Self {
        Self {
            udp_addrs: Vec::new(),
            udp_workers: 1,
            udp_recv_buffer_bytes: DEFAULT_UDP_SOCKET_BUFFER_BYTES,
            udp_send_buffer_bytes: DEFAULT_UDP_SOCKET_BUFFER_BYTES,
            tcp_addrs: Vec::new(),
            dot_addrs: Vec::new(),
            doh_addrs: Vec::new(),
            admin_addr: None,
            tls_identities: Vec::new(),
            tls_resolver: None,
            pqc_strict: false,
            rrl: RrlConfig::default(),
            cookies: DnsCookieConfig::default(),
            forward: ForwardConfig::default(),
            observability: ObservabilityConfig::default(),
            k8s_metrics_provider: None,
            readiness_gate: None,
            tcp_idle_timeout: Duration::from_secs(10),
            dot_idle_timeout: Duration::from_secs(10),
            max_tcp_connections: 4096,
            max_dot_connections: 4096,
            max_doh_connections: 4096,
            doh_max_body_bytes: DEFAULT_DOH_MAX_BODY_BYTES,
            drain_timeout: Duration::from_secs(5),
        }
    }
}

impl DnsServerConfig {
    /// Validates listener, concurrency, and `TLS` settings before binding sockets.
    ///
    /// # Errors
    ///
    /// Returns [`ServerError::Config`] if any parameter is invalid or inconsistent.
    pub fn validate(&self) -> Result<(), ServerError> {
        if !self.udp_addrs.is_empty() && self.udp_workers == 0 {
            return Err(ServerError::Config(
                "udp_workers must be >= 1 when udp_addrs is non-empty".to_owned(),
            ));
        }
        if !self.tcp_addrs.is_empty() && self.max_tcp_connections == 0 {
            return Err(ServerError::Config(
                "max_tcp_connections must be >= 1 when tcp_addrs is non-empty".to_owned(),
            ));
        }
        if !self.dot_addrs.is_empty() && self.max_dot_connections == 0 {
            return Err(ServerError::Config(
                "max_dot_connections must be >= 1 when dot_addrs is non-empty".to_owned(),
            ));
        }
        if !self.doh_addrs.is_empty() && self.max_doh_connections == 0 {
            return Err(ServerError::Config(
                "max_doh_connections must be >= 1 when doh_addrs is non-empty".to_owned(),
            ));
        }
        if (!self.dot_addrs.is_empty() || !self.doh_addrs.is_empty())
            && self.tls_resolver.is_none()
            && self.tls_identities.is_empty()
        {
            return Err(ServerError::Config(
                "tls_identities or tls_resolver must be configured when DoT or DoH listeners are enabled"
                    .to_owned(),
            ));
        }
        if self.doh_max_body_bytes == 0 || self.doh_max_body_bytes > 65_535 + 1 {
            return Err(ServerError::Config(
                "doh_max_body_bytes must be within 1..=65536".to_owned(),
            ));
        }
        Ok(())
    }
}
