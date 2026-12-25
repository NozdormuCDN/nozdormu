//! Pure translator compiling Kubernetes `Service`, `EndpointSlice`, `Node`, and static
//! `hosts` entries into a [`ClusterDnsSnapshot`].

use std::collections::{BTreeMap, HashMap};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use nozdormu_dns_gslb::{
    ClusterDnsConfig, ClusterDnsSnapshot, ClusterEndpointSpec, ClusterPortSpec, ClusterServiceKind,
    ClusterServiceSpec, GslbError, NodeHostEntry,
};

use crate::models::{KubeEndpointSlice, KubeNode, KubeService};

const SERVICE_NAME_LABEL: &str = "kubernetes.io/service-name";

/// Input bundle of watched Kubernetes cluster objects for [`ClusterDnsTranslator::translate`].
#[derive(Debug, Default, Clone)]
pub struct ClusterDnsInput {
    /// Watched `v1/Service` objects.
    pub services: Vec<KubeService>,
    /// Watched `discovery.k8s.io/v1/EndpointSlice` objects.
    pub endpoint_slices: Vec<KubeEndpointSlice>,
    /// Watched `v1/Node` objects.
    pub nodes: Vec<KubeNode>,
    /// Optional static `hosts` entries (e.g. from a mounted `NodeHosts` file).
    pub static_hosts: Vec<NodeHostEntry>,
}

/// Stateless translator from Kubernetes service-discovery objects to [`ClusterDnsSnapshot`].
#[derive(Debug, Default)]
pub struct ClusterDnsTranslator;

impl ClusterDnsTranslator {
    /// Compiles `input` into a lock-free [`ClusterDnsSnapshot`].
    ///
    /// # Errors
    ///
    /// Returns [`GslbError`] if `cfg.cluster_domain` is invalid.
    #[allow(clippy::too_many_lines)]
    pub fn translate(
        input: &ClusterDnsInput,
        cfg: &ClusterDnsConfig,
    ) -> Result<ClusterDnsSnapshot, GslbError> {
        // Index EndpointSlices by (namespace, service_name).
        let mut slices_by_svc: HashMap<(&str, &str), Vec<&KubeEndpointSlice>> = HashMap::new();
        for es in &input.endpoint_slices {
            let Some(ns) = es.metadata.namespace.as_deref() else {
                continue;
            };
            let Some(svc_name) = es.metadata.labels.get(SERVICE_NAME_LABEL) else {
                continue;
            };
            slices_by_svc
                .entry((ns, svc_name.as_str()))
                .or_default()
                .push(es);
        }

        let mut services = Vec::with_capacity(input.services.len());
        for svc in &input.services {
            let Some(ns) = svc.metadata.namespace.as_deref() else {
                continue;
            };
            let name = svc.metadata.name.as_str();
            if ns.is_empty() || name.is_empty() {
                continue;
            }

            let svc_type = svc.spec.service_type.as_deref().unwrap_or("ClusterIP");
            if svc_type.eq_ignore_ascii_case("ExternalName") {
                if let Some(ext) = svc.spec.external_name.as_deref()
                    && !ext.trim().is_empty()
                {
                    services.push(ClusterServiceSpec {
                        namespace: ns.to_owned(),
                        name: name.to_owned(),
                        kind: ClusterServiceKind::ExternalName(ext.trim().to_owned()),
                        ports: Vec::new(),
                        endpoints: Vec::new(),
                    });
                }
                continue;
            }

            let mut cluster_v4 = Vec::new();
            let mut cluster_v6 = Vec::new();
            let is_headless = svc
                .spec
                .cluster_ip
                .as_deref()
                .is_some_and(|ip| ip.eq_ignore_ascii_case("None"));
            if !is_headless {
                for raw_ip in &svc.spec.cluster_ips {
                    if let Ok(ip) = raw_ip.parse::<IpAddr>() {
                        push_unique_ip(&mut cluster_v4, &mut cluster_v6, ip);
                    }
                }
                if cluster_v4.is_empty()
                    && cluster_v6.is_empty()
                    && let Some(raw_ip) = svc.spec.cluster_ip.as_deref()
                    && let Ok(ip) = raw_ip.parse::<IpAddr>()
                {
                    push_unique_ip(&mut cluster_v4, &mut cluster_v6, ip);
                }
            }

            let matching_slices = slices_by_svc
                .get(&(ns, name))
                .map_or(&[][..], Vec::as_slice);

            let ports: Vec<ClusterPortSpec> = svc
                .spec
                .ports
                .iter()
                .filter_map(|p| {
                    let pname = p.name.as_deref()?.trim();
                    if pname.is_empty() || p.port == 0 {
                        return None;
                    }
                    let proto = p.protocol.as_deref().unwrap_or("TCP").to_ascii_lowercase();
                    // For headless Services, EndpointSlice targetPort overrides Service port when
                    // named ports differ; otherwise keep Service port per K8s DNS spec.
                    let resolved_port = if is_headless {
                        resolve_headless_port(matching_slices, pname, &proto).unwrap_or(p.port)
                    } else {
                        p.port
                    };
                    Some(ClusterPortSpec {
                        name: pname.to_owned(),
                        protocol: proto,
                        port: resolved_port,
                    })
                })
                .collect();

            if is_headless {
                let mut by_host: BTreeMap<String, (Vec<Ipv4Addr>, Vec<Ipv6Addr>)> = BTreeMap::new();
                for es in matching_slices {
                    let addr_type = es.address_type.as_deref().unwrap_or("IPv4");
                    if !addr_type.eq_ignore_ascii_case("IPv4")
                        && !addr_type.eq_ignore_ascii_case("IPv6")
                    {
                        continue;
                    }
                    for ep in &es.endpoints {
                        let ready = ep.conditions.as_ref().and_then(|c| c.ready);
                        if ready == Some(false) && !svc.spec.publish_not_ready_addresses {
                            continue;
                        }
                        for raw_addr in &ep.addresses {
                            let Ok(ip) = raw_addr.parse::<IpAddr>() else {
                                continue;
                            };
                            let host_key = ep
                                .hostname
                                .as_deref()
                                .map(str::trim)
                                .filter(|s| !s.is_empty())
                                .map_or_else(|| dashed_ip_label(ip), str::to_ascii_lowercase);
                            let slot = by_host.entry(host_key).or_default();
                            push_unique_ip(&mut slot.0, &mut slot.1, ip);
                        }
                    }
                }
                let endpoints: Vec<ClusterEndpointSpec> = by_host
                    .into_iter()
                    .map(|(hostname, (ipv4, ipv6))| ClusterEndpointSpec {
                        hostname,
                        ipv4,
                        ipv6,
                    })
                    .collect();

                services.push(ClusterServiceSpec {
                    namespace: ns.to_owned(),
                    name: name.to_owned(),
                    kind: ClusterServiceKind::Headless,
                    ports,
                    endpoints,
                });
            } else if !cluster_v4.is_empty() || !cluster_v6.is_empty() {
                services.push(ClusterServiceSpec {
                    namespace: ns.to_owned(),
                    name: name.to_owned(),
                    kind: ClusterServiceKind::ClusterIp {
                        ipv4: cluster_v4,
                        ipv6: cluster_v6,
                    },
                    ports,
                    endpoints: Vec::new(),
                });
            }
        }

        // Collect node hostnames & InternalIPs + optional static hosts.
        let mut hosts = input.static_hosts.clone();
        for node in &input.nodes {
            let mut hostnames = Vec::new();
            let mut ipv4 = Vec::new();
            let mut ipv6 = Vec::new();
            let meta_name = node.metadata.name.trim().to_ascii_lowercase();
            if !meta_name.is_empty() {
                hostnames.push(meta_name);
            }
            for addr in &node.status.addresses {
                if addr.addr_type.eq_ignore_ascii_case("Hostname") {
                    let h = addr.address.trim().to_ascii_lowercase();
                    if !h.is_empty() && !hostnames.contains(&h) {
                        hostnames.push(h);
                    }
                } else if addr.addr_type.eq_ignore_ascii_case("InternalIP")
                    && let Ok(ip) = addr.address.parse::<IpAddr>()
                {
                    push_unique_ip(&mut ipv4, &mut ipv6, ip);
                }
            }
            if !hostnames.is_empty() && (!ipv4.is_empty() || !ipv6.is_empty()) {
                hosts.push(NodeHostEntry {
                    hostnames,
                    ipv4,
                    ipv6,
                });
            }
        }

        ClusterDnsSnapshot::compile(cfg, &services, &hosts)
    }
}

fn push_unique_ip(v4: &mut Vec<Ipv4Addr>, v6: &mut Vec<Ipv6Addr>, ip: IpAddr) {
    match ip {
        IpAddr::V4(a) => {
            if !v4.contains(&a) {
                v4.push(a);
            }
        }
        IpAddr::V6(a) => {
            if !v6.contains(&a) {
                v6.push(a);
            }
        }
    }
}

fn dashed_ip_label(ip: IpAddr) -> String {
    match ip {
        IpAddr::V4(v4) => v4.to_string().replace('.', "-"),
        IpAddr::V6(v6) => v6.to_string().replace(':', "-"),
    }
}

fn resolve_headless_port(
    slices: &[&KubeEndpointSlice],
    port_name: &str,
    proto: &str,
) -> Option<u16> {
    for es in slices {
        for p in &es.ports {
            let matches_name = p
                .name
                .as_deref()
                .is_some_and(|n| n.eq_ignore_ascii_case(port_name));
            let matches_proto = p
                .protocol
                .as_deref()
                .unwrap_or("TCP")
                .eq_ignore_ascii_case(proto);
            if matches_name
                && matches_proto
                && let Some(port) = p.port
                && port > 0
            {
                return Some(port);
            }
        }
    }
    None
}
