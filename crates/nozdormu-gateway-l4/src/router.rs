//! Compiled L4 route tables (`TCPRoute`, `TLSRoute` passthrough, `UDPRoute`) and per-IP
//! concurrent connection limiting.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use nozdormu_edge_rules::IpCidrAcl;
use nozdormu_gateway_ir::{L4RouteKind, L4RouteSpec, RouteId, WeightedBackendRef};
use parking_lot::Mutex;

use crate::error::L4Error;

const DEFAULT_L4_IDLE_TIMEOUT: Duration = Duration::from_secs(120);
const DEFAULT_UDP_IDLE_TIMEOUT: Duration = Duration::from_secs(60);

/// Sharded per-client-IP concurrent connection counter with RAII drop release.
#[derive(Debug, Default)]
pub struct PerIpConnLimiter {
    counts: Mutex<HashMap<IpAddr, u32>>,
}

/// RAII permit released automatically when a proxied L4 TCP/TLS connection closes.
#[derive(Debug)]
pub struct ConnPermit {
    limiter: Arc<PerIpConnLimiter>,
    ip: IpAddr,
}

impl Drop for ConnPermit {
    fn drop(&mut self) {
        let mut guard = self.limiter.counts.lock();
        if let Some(cnt) = guard.get_mut(&self.ip) {
            if *cnt <= 1 {
                guard.remove(&self.ip);
            } else {
                *cnt -= 1;
            }
        }
    }
}

/// Returned when a client IP exceeds its concurrent connection quota.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConnLimitExceeded;

impl PerIpConnLimiter {
    /// Creates a new empty [`PerIpConnLimiter`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Attempts to acquire a connection permit for `ip`. Returns `None` if `max_per_ip > 0` and
    /// the client already holds that many active connections.
    #[must_use]
    pub fn try_acquire(self: &Arc<Self>, ip: IpAddr, max_per_ip: u32) -> Option<ConnPermit> {
        if max_per_ip == 0 {
            return None;
        }
        let mut guard = self.counts.lock();
        let entry = guard.entry(ip).or_insert(0);
        if *entry >= max_per_ip {
            return None;
        }
        *entry += 1;
        drop(guard);
        Some(ConnPermit {
            limiter: Arc::clone(self),
            ip,
        })
    }

    /// Attempts to acquire a connection permit when `max_per_ip > 0`, returning `Ok(None)` when
    /// unlimited or `Err(ConnLimitExceeded)` when the limit is reached.
    ///
    /// # Errors
    ///
    /// Returns [`ConnLimitExceeded`] when `ip` has reached `max_per_ip`.
    pub fn check_and_acquire(
        self: &Arc<Self>,
        ip: IpAddr,
        max_per_ip: u32,
    ) -> Result<Option<ConnPermit>, ConnLimitExceeded> {
        if max_per_ip == 0 {
            return Ok(None);
        }
        self.try_acquire(ip, max_per_ip)
            .map(Some)
            .ok_or(ConnLimitExceeded)
    }
}

/// Compiled L4 route entry ready for zero-lock dispatch.
#[derive(Debug, Clone)]
pub struct CompiledL4Route {
    /// Logical route identifier.
    pub id: RouteId,
    /// Weighted upstream pool targets.
    pub backends: Vec<WeightedBackendRef>,
    /// Compiled IPv4/IPv6 CIDR access control list.
    pub acl: IpCidrAcl,
    /// Maximum concurrent connections per client IP (`0` = unlimited).
    pub max_connections_per_ip: u32,
    /// Session idle timeout.
    pub idle_timeout: Duration,
    /// Per-IP connection limiter shared across all connections on this route.
    pub limiter: Arc<PerIpConnLimiter>,
}

#[derive(Debug, Default)]
struct PortTlsRoutes {
    exact: HashMap<String, Arc<CompiledL4Route>>,
    wildcard: HashMap<String, Arc<CompiledL4Route>>,
    catchall: Option<Arc<CompiledL4Route>>,
}

impl PortTlsRoutes {
    fn resolve(&self, sni: Option<&str>) -> Option<&Arc<CompiledL4Route>> {
        if let Some(raw) = sni {
            let norm = normalize_sni(raw);
            if let Some(r) = self.exact.get(&norm) {
                return Some(r);
            }
            let mut rest = norm.as_str();
            while let Some((label, parent)) = rest.split_once('.') {
                if !label.is_empty()
                    && let Some(r) = self.wildcard.get(parent)
                {
                    return Some(r);
                }
                rest = parent;
            }
        }
        self.catchall.as_ref()
    }
}

/// Immutable compiled L4 routing table covering TCP, TLS SNI passthrough, and UDP routes.
#[derive(Debug, Default)]
pub struct L4RouteTable {
    tls: HashMap<u16, PortTlsRoutes>,
    tcp: HashMap<u16, Arc<CompiledL4Route>>,
    udp: HashMap<u16, Arc<CompiledL4Route>>,
}

impl L4RouteTable {
    /// Creates an empty [`L4RouteTable`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns `true` when at least one TLS passthrough route is configured.
    #[must_use]
    pub fn has_tls_routes(&self) -> bool {
        !self.tls.is_empty()
    }

    /// Compiles a slice of [`L4RouteSpec`] entries into an immutable [`L4RouteTable`].
    ///
    /// # Errors
    ///
    /// Returns [`L4Error::Rules`] if any route CIDR ACL is malformed.
    pub fn compile(specs: &[L4RouteSpec]) -> Result<Self, L4Error> {
        let mut table = Self::new();
        for spec in specs {
            let acl = IpCidrAcl::compile(&spec.acl)?;
            let default_idle = match spec.kind {
                L4RouteKind::Udp => DEFAULT_UDP_IDLE_TIMEOUT,
                L4RouteKind::Tcp | L4RouteKind::TlsPassthrough { .. } => DEFAULT_L4_IDLE_TIMEOUT,
            };
            let idle_timeout = if spec.idle_timeout_secs == 0 {
                default_idle
            } else {
                Duration::from_secs(spec.idle_timeout_secs)
            };
            let compiled = Arc::new(CompiledL4Route {
                id: spec.id.clone(),
                backends: spec.backends.clone(),
                acl,
                max_connections_per_ip: spec.max_connections_per_ip,
                idle_timeout,
                limiter: Arc::new(PerIpConnLimiter::new()),
            });

            match &spec.kind {
                L4RouteKind::Tcp => {
                    table.tcp.insert(spec.listener_port, compiled);
                }
                L4RouteKind::Udp => {
                    table.udp.insert(spec.listener_port, compiled);
                }
                L4RouteKind::TlsPassthrough { sni_hostnames } => {
                    let slot = table.tls.entry(spec.listener_port).or_default();
                    if sni_hostnames.is_empty() {
                        slot.catchall = Some(compiled);
                    } else {
                        for host in sni_hostnames {
                            let norm = normalize_sni(host);
                            if norm == "*" {
                                slot.catchall = Some(Arc::clone(&compiled));
                            } else if let Some(base) = norm.strip_prefix("*.") {
                                if !base.is_empty() && !base.contains('*') {
                                    slot.wildcard.insert(base.to_owned(), Arc::clone(&compiled));
                                }
                            } else if !norm.is_empty() {
                                slot.exact.insert(norm, Arc::clone(&compiled));
                            }
                        }
                    }
                }
            }
        }
        Ok(table)
    }

    /// Matches a `TLSRoute` passthrough rule by listener port and optional SNI hostname.
    #[must_use]
    pub fn match_tls_passthrough(
        &self,
        port: u16,
        sni: Option<&str>,
    ) -> Option<Arc<CompiledL4Route>> {
        self.tls
            .get(&port)
            .and_then(|slot| slot.resolve(sni))
            .map(Arc::clone)
    }

    /// Matches a `TCPRoute` rule by listener port.
    #[must_use]
    pub fn match_tcp(&self, port: u16) -> Option<Arc<CompiledL4Route>> {
        self.tcp.get(&port).map(Arc::clone)
    }

    /// Matches a `UDPRoute` rule by listener port.
    #[must_use]
    pub fn match_udp(&self, port: u16) -> Option<Arc<CompiledL4Route>> {
        self.udp.get(&port).map(Arc::clone)
    }
}

/// Compiles `trusted_proxy_cidrs` into an [`IpCidrAcl`].
///
/// Fails closed (`default_allow = false`) so empty lists trust NO peer by default.
///
/// # Errors
///
/// Returns [`L4Error::Rules`] if any CIDR entry is malformed.
pub fn compile_trusted_proxy_acl(cidrs: &[String]) -> Result<IpCidrAcl, L4Error> {
    let cfg = nozdormu_proto::IpAclConfig {
        allow_cidrs: cidrs.to_vec(),
        deny_cidrs: Vec::new(),
        default_allow: false,
    };
    Ok(IpCidrAcl::compile(&cfg)?)
}

fn normalize_sni(raw: &str) -> String {
    raw.trim()
        .strip_suffix('.')
        .unwrap_or_else(|| raw.trim())
        .to_ascii_lowercase()
}
