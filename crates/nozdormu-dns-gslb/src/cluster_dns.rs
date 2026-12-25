//! Compiled Kubernetes Cluster DNS (`v1.1.0`), `NodeHosts`, and reverse `PTR` snapshot.
//!
//! Serves `cluster.local.` authoritatively (including `ClusterIP`, `Headless`/`StatefulSet` with
//! round-robin answer rotation, `SRV` with optional glue, `ExternalName` `CNAME` chasing, O(1)
//! `pods insecure` synthesis, `ENT` `NODATA`, and immediate `NXDOMAIN` + `SOA` to absorb
//! `ndots:5` search-domain storms). Reverse `PTR` and `NodeHosts` lookups fall through cleanly
//! when an IP or hostname is not owned by the cluster.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::str::FromStr;
use std::sync::atomic::{AtomicUsize, Ordering};

use nozdormu_dns_wire::{
    DnsHeader, DnsMessage, DnsName, DnsQuestion, DnsRecord, Edns0Opt, FastQuery, Opcode, RCode,
    RData, RecordClass, RecordType, encode_precompiled_fast_response, precompile_static_rrset_wire,
};
use rustc_hash::{FxHashMap, FxHashSet};
use smallvec::SmallVec;

use crate::error::GslbError;
use crate::snapshot::PrecompiledRrset;

/// Default Kubernetes cluster DNS domain.
pub const DEFAULT_CLUSTER_DOMAIN: &str = "cluster.local";

/// Default TTL in seconds for synthesized cluster DNS records (matches `CoreDNS` Kubernetes default).
pub const DEFAULT_CLUSTER_TTL_SECS: u32 = 5;

/// Default TTL in seconds for node hostname records (matches K3s `NodeHosts` default).
pub const DEFAULT_NODE_HOSTS_TTL_SECS: u32 = 60;

/// Kubernetes DNS specification version advertised via `dns-version.<cluster-domain>` `TXT`.
pub const K8S_DNS_SPEC_VERSION: &str = "1.1.0";

/// Maximum `CNAME` chase hops inside the cluster DNS namespace.
const MAX_INTERNAL_CNAME_HOPS: usize = 4;

/// `EDNS0` UDP payload size advertised in cluster DNS responses.
const CLUSTER_EDNS_UDP_SIZE: u16 = 1232;

/// Controls whether `<ip-dashed>.<ns>.pod.<cluster-domain>` records are synthesized.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum PodsMode {
    /// Synthesize `A`/`AAAA` algorithmically for any valid dashed IP label (`CoreDNS` `pods insecure`).
    #[default]
    Insecure,
    /// Do not synthesize `pod.<cluster-domain>` records.
    Disabled,
}

/// Configuration knobs for compiling a [`ClusterDnsSnapshot`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClusterDnsConfig {
    /// Cluster domain origin (default `"cluster.local"`).
    pub cluster_domain: String,
    /// Record TTL in seconds (default `5`).
    pub ttl_secs: u32,
    /// Pod hostname synthesis mode (default [`PodsMode::Insecure`]).
    pub pods_mode: PodsMode,
    /// Optional IPv4 address for `ns.dns.<cluster-domain>` (defaults to `10.43.0.10`).
    pub ns_ip: Option<Ipv4Addr>,
}

impl Default for ClusterDnsConfig {
    fn default() -> Self {
        Self {
            cluster_domain: DEFAULT_CLUSTER_DOMAIN.to_owned(),
            ttl_secs: DEFAULT_CLUSTER_TTL_SECS,
            pods_mode: PodsMode::Insecure,
            ns_ip: None,
        }
    }
}

/// Named port exposed by a Kubernetes `Service`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClusterPortSpec {
    /// Port name (e.g. `"http"`, `"postgresql"`).
    pub name: String,
    /// Transport protocol (`"tcp"`, `"udp"`, `"sctp"`).
    pub protocol: String,
    /// Port number (`1..=65535`).
    pub port: u16,
}

/// Single endpoint belonging to a Kubernetes `Service`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClusterEndpointSpec {
    /// Endpoint hostname (already sanitized; falls back to dashed IP when empty).
    pub hostname: String,
    /// IPv4 addresses for this endpoint.
    pub ipv4: Vec<Ipv4Addr>,
    /// IPv6 addresses for this endpoint.
    pub ipv6: Vec<Ipv6Addr>,
}

/// Service address kind mapped into DNS records.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClusterServiceKind {
    /// Normal virtual-IP Service (`ClusterIP`).
    ClusterIp {
        /// Assigned IPv4 ClusterIP(s).
        ipv4: Vec<Ipv4Addr>,
        /// Assigned IPv6 ClusterIP(s).
        ipv6: Vec<Ipv6Addr>,
    },
    /// Headless Service (`clusterIP: None`).
    Headless,
    /// `ExternalName` Service pointing to an external DNS name.
    ExternalName(String),
}

/// Normalized Kubernetes `Service` input compiled into [`ClusterDnsSnapshot`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClusterServiceSpec {
    /// Service namespace.
    pub namespace: String,
    /// Service name.
    pub name: String,
    /// Addressing kind.
    pub kind: ClusterServiceKind,
    /// Exposed named ports for `SRV` record generation.
    pub ports: Vec<ClusterPortSpec>,
    /// Ready endpoints (or all endpoints when `publishNotReadyAddresses: true`).
    pub endpoints: Vec<ClusterEndpointSpec>,
}

/// Hostname-to-IP mapping loaded from Kubernetes `Node` objects or a `hosts` file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NodeHostEntry {
    /// Associated hostnames (e.g. `["k3s-server-1"]`).
    pub hostnames: Vec<String>,
    /// Associated IPv4 addresses.
    pub ipv4: Vec<Ipv4Addr>,
    /// Associated IPv6 addresses.
    pub ipv6: Vec<Ipv6Addr>,
}

/// Parses an `/etc/hosts`-style file (such as K3s `NodeHosts`) into [`NodeHostEntry`] items.
#[must_use]
pub fn parse_hosts_file_str(raw: &str) -> Vec<NodeHostEntry> {
    let mut out = Vec::new();
    for line in raw.lines() {
        let stripped = line.split('#').next().unwrap_or("").trim();
        if stripped.is_empty() {
            continue;
        }
        let mut parts = stripped.split_whitespace();
        let Some(ip_str) = parts.next() else {
            continue;
        };
        let Ok(ip) = ip_str.parse::<IpAddr>() else {
            continue;
        };
        let hostnames: Vec<String> = parts.map(str::to_ascii_lowercase).collect();
        if hostnames.is_empty() {
            continue;
        }
        let (ipv4, ipv6) = match ip {
            IpAddr::V4(v4) => (vec![v4], Vec::new()),
            IpAddr::V6(v6) => (Vec::new(), vec![v6]),
        };
        out.push(NodeHostEntry {
            hostnames,
            ipv4,
            ipv6,
        });
    }
    out
}

/// Outcome of evaluating a query against [`ClusterDnsSnapshot`].
#[derive(Debug)]
#[allow(clippy::large_enum_variant)]
pub enum ClusterResolution {
    /// Query does not belong to the cluster DNS namespace (fall through to Tier 2 / Tier 3).
    Fallthrough,
    /// Query was fully answered synchronously inside [`ClusterDnsSnapshot`].
    Answered(DnsMessage),
    /// Query hit an `ExternalName` `CNAME` whose target lies outside the cluster; caller should
    /// chase `target` for `qtype` via the upstream forwarder/cache and prepend `cname_record`.
    ChaseExternalCname {
        /// Request `TXID`.
        query_id: u16,
        /// Request `RD` flag.
        rd: bool,
        /// Request `CD` flag.
        cd: bool,
        /// Echoed question.
        question: DnsQuestion,
        /// Authoritative `CNAME` record from `cluster.local`.
        cname_record: DnsRecord,
        /// Canonical target hostname to resolve externally.
        target: DnsName,
        /// Desired RRTYPE (`A` or `AAAA`).
        qtype: RecordType,
        /// Client `EDNS0` metadata if present.
        client_edns: Option<Edns0Opt>,
    },
}

/// Precompiled `A`/`AAAA` set for a single owner with optional lock-free round-robin rotation.
#[derive(Debug, Default)]
struct ClusterOwnerData {
    ipv4: Vec<Ipv4Addr>,
    ipv6: Vec<Ipv6Addr>,
    cname: Option<DnsName>,
    txt: Vec<Vec<u8>>,
    srv: Vec<SrvEntry>,
    ns: Vec<DnsName>,
    ttl: u32,
    precompiled_v4: Option<PrecompiledRrset>,
    precompiled_v6: Option<PrecompiledRrset>,
    precompiled_txt: Option<PrecompiledRrset>,
}

#[derive(Debug, Clone)]
struct SrvEntry {
    priority: u16,
    weight: u16,
    port: u16,
    target: DnsName,
    glue_v4: Vec<Ipv4Addr>,
    glue_v6: Vec<Ipv6Addr>,
}

#[derive(Debug, Default)]
struct HostsEntry {
    ipv4: Vec<Ipv4Addr>,
    ipv6: Vec<Ipv6Addr>,
}

/// Immutable compiled snapshot of Kubernetes Cluster DNS, `NodeHosts`, and reverse `PTR` state.
#[derive(Debug)]
pub struct ClusterDnsSnapshot {
    domain: DnsName,
    pod_suffix: DnsName,
    ns_name: DnsName,
    soa_rdata: RData,
    ttl_secs: u32,
    node_ttl_secs: u32,
    pods_mode: PodsMode,
    owners: FxHashMap<DnsName, ClusterOwnerData>,
    empty_non_terminals: FxHashSet<DnsName>,
    hosts_forward: FxHashMap<DnsName, HostsEntry>,
    ptr_reverse: FxHashMap<IpAddr, SmallVec<[DnsName; 2]>>,
    rr_cursor: AtomicUsize,
    record_count: usize,
    precompiled_nxdomain_soa_tail: Box<[u8]>,
}

impl ClusterDnsSnapshot {
    /// Compiles a complete [`ClusterDnsSnapshot`] from normalized K8s services and node hosts.
    ///
    /// # Errors
    ///
    /// Returns [`GslbError::Wire`] if `config.cluster_domain` is invalid.
    #[allow(clippy::too_many_lines)]
    pub fn compile(
        config: &ClusterDnsConfig,
        services: &[ClusterServiceSpec],
        hosts: &[NodeHostEntry],
    ) -> Result<Self, GslbError> {
        let domain = normalize_dns_name(&config.cluster_domain)?;
        let pod_suffix = domain.prepend_label(b"pod")?;
        let ns_name = domain.prepend_label(b"dns")?.prepend_label(b"ns")?;
        let rname = domain.prepend_label(b"hostmaster")?;
        let dns_version_name = domain.prepend_label(b"dns-version")?;
        let ns_ip = config.ns_ip.unwrap_or(Ipv4Addr::new(10, 43, 0, 10));
        let ttl = config.ttl_secs.max(1);

        let soa_rdata = RData::SOA {
            mname: ns_name.clone(),
            rname,
            serial: 1,
            refresh: 7200,
            retry: 1800,
            expire: 86_400,
            minimum: 30,
        };

        let mut owners: FxHashMap<DnsName, ClusterOwnerData> = FxHashMap::default();
        let mut ents: FxHashSet<DnsName> = FxHashSet::default();
        let mut ptr_reverse: FxHashMap<IpAddr, SmallVec<[DnsName; 2]>> = FxHashMap::default();
        let mut hosts_forward: FxHashMap<DnsName, HostsEntry> = FxHashMap::default();

        // Apex SOA & NS
        let apex = owners
            .entry(domain.clone())
            .or_insert_with(|| ClusterOwnerData {
                ttl,
                ..Default::default()
            });
        apex.ns.push(ns_name.clone());

        // ns.dns.<domain>
        let ns_owner = owners
            .entry(ns_name.clone())
            .or_insert_with(|| ClusterOwnerData {
                ttl,
                ..Default::default()
            });
        ns_owner.ipv4.push(ns_ip);
        insert_ents(&mut ents, &ns_name, &domain);

        // dns-version.<domain> TXT "1.1.0"
        let ver_owner =
            owners
                .entry(dns_version_name.clone())
                .or_insert_with(|| ClusterOwnerData {
                    ttl: 300,
                    ..Default::default()
                });
        ver_owner.txt.push(K8S_DNS_SPEC_VERSION.as_bytes().to_vec());
        insert_ents(&mut ents, &dns_version_name, &domain);

        let svc_suffix = domain.prepend_label(b"svc")?;

        for svc in services {
            let ns_lbl = svc.namespace.trim().to_ascii_lowercase();
            let svc_lbl = svc.name.trim().to_ascii_lowercase();
            if ns_lbl.is_empty() || svc_lbl.is_empty() {
                continue;
            }
            let Ok(svc_fqdn) = svc_suffix
                .prepend_label(ns_lbl.as_bytes())
                .and_then(|n| n.prepend_label(svc_lbl.as_bytes()))
            else {
                continue;
            };
            insert_ents(&mut ents, &svc_fqdn, &domain);

            match &svc.kind {
                ClusterServiceKind::ClusterIp { ipv4, ipv6 } => {
                    let entry =
                        owners
                            .entry(svc_fqdn.clone())
                            .or_insert_with(|| ClusterOwnerData {
                                ttl,
                                ..Default::default()
                            });
                    for &ip in ipv4 {
                        if !entry.ipv4.contains(&ip) {
                            entry.ipv4.push(ip);
                        }
                        push_ptr(&mut ptr_reverse, IpAddr::V4(ip), &svc_fqdn);
                    }
                    for &ip in ipv6 {
                        if !entry.ipv6.contains(&ip) {
                            entry.ipv6.push(ip);
                        }
                        push_ptr(&mut ptr_reverse, IpAddr::V6(ip), &svc_fqdn);
                    }

                    for p in &svc.ports {
                        if let Some(srv_owner) = build_srv_owner(&svc_fqdn, &p.name, &p.protocol) {
                            insert_ents(&mut ents, &srv_owner, &domain);
                            let se = owners.entry(srv_owner).or_insert_with(|| ClusterOwnerData {
                                ttl,
                                ..Default::default()
                            });
                            se.srv.push(SrvEntry {
                                priority: 0,
                                weight: 100,
                                port: p.port,
                                target: svc_fqdn.clone(),
                                glue_v4: ipv4.clone(),
                                glue_v6: ipv6.clone(),
                            });
                        }
                    }
                }
                ClusterServiceKind::Headless => {
                    // Always register owner even with 0 ready endpoints so queries return NODATA
                    // rather than NXDOMAIN (matches Kubernetes DNS spec & CoreDNS behavior).
                    let svc_entry =
                        owners
                            .entry(svc_fqdn.clone())
                            .or_insert_with(|| ClusterOwnerData {
                                ttl,
                                ..Default::default()
                            });
                    for ep in &svc.endpoints {
                        for &ip in &ep.ipv4 {
                            if !svc_entry.ipv4.contains(&ip) {
                                svc_entry.ipv4.push(ip);
                            }
                        }
                        for &ip in &ep.ipv6 {
                            if !svc_entry.ipv6.contains(&ip) {
                                svc_entry.ipv6.push(ip);
                            }
                        }
                    }

                    let ep_count = svc.endpoints.len().max(1);
                    let weight = u16::try_from((100 / ep_count).max(1)).unwrap_or(1);

                    for ep in &svc.endpoints {
                        let ep_lbl = ep.hostname.trim().to_ascii_lowercase();
                        let ep_fqdn = if ep_lbl.is_empty() {
                            None
                        } else {
                            svc_fqdn.prepend_label(ep_lbl.as_bytes()).ok()
                        };
                        if let Some(ref fqdn) = ep_fqdn {
                            insert_ents(&mut ents, fqdn, &domain);
                            let ee =
                                owners
                                    .entry(fqdn.clone())
                                    .or_insert_with(|| ClusterOwnerData {
                                        ttl,
                                        ..Default::default()
                                    });
                            for &ip in &ep.ipv4 {
                                if !ee.ipv4.contains(&ip) {
                                    ee.ipv4.push(ip);
                                }
                                push_ptr(&mut ptr_reverse, IpAddr::V4(ip), fqdn);
                            }
                            for &ip in &ep.ipv6 {
                                if !ee.ipv6.contains(&ip) {
                                    ee.ipv6.push(ip);
                                }
                                push_ptr(&mut ptr_reverse, IpAddr::V6(ip), fqdn);
                            }
                        } else {
                            for &ip in &ep.ipv4 {
                                push_ptr(&mut ptr_reverse, IpAddr::V4(ip), &svc_fqdn);
                            }
                            for &ip in &ep.ipv6 {
                                push_ptr(&mut ptr_reverse, IpAddr::V6(ip), &svc_fqdn);
                            }
                        }

                        let target_fqdn = ep_fqdn.unwrap_or_else(|| svc_fqdn.clone());
                        for p in &svc.ports {
                            if let Some(srv_owner) =
                                build_srv_owner(&svc_fqdn, &p.name, &p.protocol)
                            {
                                insert_ents(&mut ents, &srv_owner, &domain);
                                let se =
                                    owners.entry(srv_owner).or_insert_with(|| ClusterOwnerData {
                                        ttl,
                                        ..Default::default()
                                    });
                                se.srv.push(SrvEntry {
                                    priority: 0,
                                    weight,
                                    port: p.port,
                                    target: target_fqdn.clone(),
                                    glue_v4: ep.ipv4.clone(),
                                    glue_v6: ep.ipv6.clone(),
                                });
                            }
                        }
                    }
                }
                ClusterServiceKind::ExternalName(target_str) => {
                    if let Ok(target) = normalize_dns_name(target_str) {
                        let entry = owners.entry(svc_fqdn).or_insert_with(|| ClusterOwnerData {
                            ttl,
                            ..Default::default()
                        });
                        entry.cname = Some(target);
                    }
                }
            }
        }

        // Precompile static single-answer/multi-answer wire blocks for zero-alloc UDP replies.
        let mut record_count = 0usize;
        for (owner, data) in &mut owners {
            record_count = record_count
                .saturating_add(data.ipv4.len())
                .saturating_add(data.ipv6.len())
                .saturating_add(data.txt.len())
                .saturating_add(data.srv.len())
                .saturating_add(data.ns.len())
                .saturating_add(usize::from(data.cname.is_some()));

            if data.cname.is_none() && data.ipv4.len() == 1 {
                let rrs = [DnsRecord::new(
                    owner.clone(),
                    data.ttl,
                    RData::A(data.ipv4[0]),
                )];
                if let Ok(Some(wire)) =
                    precompile_static_rrset_wire(owner, false, RecordType::A, &rrs)
                {
                    data.precompiled_v4 = Some(PrecompiledRrset {
                        wire: wire.into_boxed_slice(),
                        an_count: 1,
                    });
                }
            }
            if data.cname.is_none() && data.ipv6.len() == 1 {
                let rrs = [DnsRecord::new(
                    owner.clone(),
                    data.ttl,
                    RData::AAAA(data.ipv6[0]),
                )];
                if let Ok(Some(wire)) =
                    precompile_static_rrset_wire(owner, false, RecordType::AAAA, &rrs)
                {
                    data.precompiled_v6 = Some(PrecompiledRrset {
                        wire: wire.into_boxed_slice(),
                        an_count: 1,
                    });
                }
            }
            if !data.txt.is_empty() {
                let rrs: Vec<DnsRecord> = data
                    .txt
                    .iter()
                    .map(|chunks| {
                        DnsRecord::new(owner.clone(), data.ttl, RData::TXT(vec![chunks.clone()]))
                    })
                    .collect();
                if let Ok(an_count) = u16::try_from(rrs.len())
                    && let Ok(Some(wire)) =
                        precompile_static_rrset_wire(owner, false, RecordType::TXT, &rrs)
                {
                    data.precompiled_txt = Some(PrecompiledRrset {
                        wire: wire.into_boxed_slice(),
                        an_count,
                    });
                }
            }
        }

        // NodeHosts / hosts_file forward & reverse index.
        for h in hosts {
            for name_str in &h.hostnames {
                let Ok(name) = normalize_dns_name(name_str) else {
                    continue;
                };
                let entry = hosts_forward.entry(name.clone()).or_default();
                for &ip in &h.ipv4 {
                    if !entry.ipv4.contains(&ip) {
                        entry.ipv4.push(ip);
                        record_count = record_count.saturating_add(1);
                    }
                    push_ptr(&mut ptr_reverse, IpAddr::V4(ip), &name);
                }
                for &ip in &h.ipv6 {
                    if !entry.ipv6.contains(&ip) {
                        entry.ipv6.push(ip);
                        record_count = record_count.saturating_add(1);
                    }
                    push_ptr(&mut ptr_reverse, IpAddr::V6(ip), &name);
                }
            }
        }

        // Precompile Authority SOA record bytes for fast NXDOMAIN/NODATA responses.
        let soa_rr = DnsRecord::new(domain.clone(), 30, soa_rdata.clone());
        let mut soa_tail = Vec::with_capacity(96);
        let _ = nozdormu_dns_wire::encode_message_into(
            &DnsMessage {
                header: DnsHeader {
                    id: 0,
                    qr: true,
                    opcode: Opcode::Query,
                    aa: true,
                    tc: false,
                    rd: true,
                    ra: true,
                    z: false,
                    ad: false,
                    cd: false,
                    rcode: RCode::NoError,
                    qd_count: 0,
                    an_count: 0,
                    ns_count: 1,
                    ar_count: 0,
                },
                questions: Vec::new(),
                answers: Vec::new(),
                authorities: vec![soa_rr],
                additionals: Vec::new(),
                edns: None,
            },
            CLUSTER_EDNS_UDP_SIZE as usize,
            &mut soa_tail,
        );
        let precompiled_nxdomain_soa_tail = if soa_tail.len() > 12 {
            soa_tail[12..].to_vec().into_boxed_slice()
        } else {
            Box::new([])
        };

        Ok(Self {
            domain,
            pod_suffix,
            ns_name,
            soa_rdata,
            ttl_secs: ttl,
            node_ttl_secs: DEFAULT_NODE_HOSTS_TTL_SECS,
            pods_mode: config.pods_mode,
            owners,
            empty_non_terminals: ents,
            hosts_forward,
            ptr_reverse,
            rr_cursor: AtomicUsize::new(0),
            record_count,
            precompiled_nxdomain_soa_tail,
        })
    }

    /// Returns the total count of compiled DNS records in this snapshot.
    #[must_use]
    pub const fn record_count(&self) -> usize {
        self.record_count
    }

    /// Returns the configured cluster domain origin.
    #[must_use]
    pub const fn domain(&self) -> &DnsName {
        &self.domain
    }

    /// Zero-allocation UDP fast-path attempt returning `Some(len)` when `fast` was answered
    /// completely inside `tx_out`. Returns `None` if it should fall through or take the full
    /// `resolve()` path (e.g. `SRV`, round-robin multi-IP, `ExternalName` chasing, or `EDNS0` overflow).
    #[must_use]
    #[allow(clippy::too_many_arguments)]
    pub fn try_resolve_fast_udp_into(
        &self,
        fast: &FastQuery<'_>,
        ra: bool,
        max_bytes: usize,
        tx_out: &mut [u8],
    ) -> Option<(usize, bool /* is_nxdomain */)> {
        if fast.qclass != RecordClass::IN {
            return None;
        }
        let qname = &fast.canonical_qname;

        if qname.is_subdomain_of(&self.domain) {
            if let Some(owner) = self.owners.get(qname) {
                let pre = match fast.qtype {
                    RecordType::A => owner.precompiled_v4.as_ref(),
                    RecordType::AAAA => owner.precompiled_v6.as_ref(),
                    RecordType::TXT => owner.precompiled_txt.as_ref(),
                    _ => None,
                };
                if let Some(p) = pre {
                    let len = encode_precompiled_fast_response(
                        fast,
                        &p.wire,
                        p.an_count,
                        CLUSTER_EDNS_UDP_SIZE,
                        None,
                        None,
                        max_bytes,
                        tx_out,
                    )?;
                    if ra && fast.header.rd {
                        tx_out[3] |= 0x80;
                    }
                    return Some((len, false));
                }
                return None;
            }
            if self.empty_non_terminals.contains(qname) {
                return None;
            }
            // Check pods insecure before declaring NXDOMAIN.
            if self.pods_mode == PodsMode::Insecure && qname.is_subdomain_of(&self.pod_suffix) {
                return None;
            }
            // Guaranteed NXDOMAIN inside cluster domain (no heap alloc).
            let q_len = fast.raw_question.len();
            let opt_len = if fast.edns.is_some() { 11 } else { 0 };
            let soa_len = self.precompiled_nxdomain_soa_tail.len();
            if soa_len > 0 {
                let total = 12 + q_len + soa_len + opt_len;
                if total <= max_bytes && total <= tx_out.len() {
                    let hdr = DnsHeader {
                        id: fast.header.id,
                        qr: true,
                        opcode: Opcode::Query,
                        aa: true,
                        tc: false,
                        rd: fast.header.rd,
                        ra: ra && fast.header.rd,
                        z: false,
                        ad: false,
                        cd: fast.header.cd,
                        rcode: RCode::NxDomain,
                        qd_count: 1,
                        an_count: 0,
                        ns_count: 1,
                        ar_count: u16::from(opt_len > 0),
                    };
                    tx_out[..12].copy_from_slice(&hdr.to_bytes());
                    tx_out[12..12 + q_len].copy_from_slice(fast.raw_question);
                    tx_out[12 + q_len..12 + q_len + soa_len]
                        .copy_from_slice(&self.precompiled_nxdomain_soa_tail);
                    if opt_len > 0 {
                        let off = 12 + q_len + soa_len;
                        tx_out[off] = 0; // root
                        tx_out[off + 1..off + 3].copy_from_slice(&41u16.to_be_bytes());
                        tx_out[off + 3..off + 5]
                            .copy_from_slice(&CLUSTER_EDNS_UDP_SIZE.to_be_bytes());
                        tx_out[off + 5..off + 11].fill(0);
                    }
                    return Some((total, true));
                }
            }
            return None;
        }

        // Hosts forward (single-IP fast path omitted for simplicity; falls to full resolve).
        None
    }

    /// Evaluates a full [`DnsMessage`] query against Cluster DNS, `NodeHosts`, and reverse `PTR`.
    #[must_use]
    pub fn resolve(&self, query: &DnsMessage, ra: bool) -> ClusterResolution {
        if query.header.opcode != Opcode::Query || query.questions.len() != 1 {
            return ClusterResolution::Fallthrough;
        }
        let q = &query.questions[0];
        if q.qclass != RecordClass::IN && q.qclass != RecordClass::ANY {
            return ClusterResolution::Fallthrough;
        }
        let qname = q.name.to_canonical();
        let rd = query.header.rd;
        let cd = query.header.cd;

        // 1. Inside cluster domain (`cluster.local.`).
        if qname.is_subdomain_of(&self.domain) {
            return self.resolve_cluster_domain(
                query.header.id,
                rd,
                cd,
                ra && rd,
                q,
                &qname,
                query.edns.clone(),
            );
        }

        // 2. Reverse PTR lookup (`in-addr.arpa.` / `ip6.arpa.`).
        if let Some(ip) = parse_reverse_ptr_ip(&qname) {
            if let Some(targets) = self.ptr_reverse.get(&ip) {
                if q.qtype == RecordType::PTR || q.qtype == RecordType::ANY {
                    let answers: Vec<DnsRecord> = targets
                        .iter()
                        .map(|t| {
                            DnsRecord::new(q.name.clone(), self.ttl_secs, RData::PTR(t.clone()))
                        })
                        .collect();
                    return ClusterResolution::Answered(build_response(
                        query.header.id,
                        true,
                        rd,
                        ra && rd,
                        cd,
                        RCode::NoError,
                        q.clone(),
                        answers,
                        Vec::new(),
                        Vec::new(),
                        query.edns.is_some(),
                    ));
                }
                return ClusterResolution::Answered(build_response(
                    query.header.id,
                    true,
                    rd,
                    ra && rd,
                    cd,
                    RCode::NoError,
                    q.clone(),
                    Vec::new(),
                    Vec::new(),
                    Vec::new(),
                    query.edns.is_some(),
                ));
            }
            return ClusterResolution::Fallthrough;
        }

        // 3. NodeHosts / hosts_file lookup (fall through on miss; NODATA on family mismatch).
        if let Some(host) = self.hosts_forward.get(&qname) {
            let mut answers = Vec::new();
            if q.qtype == RecordType::A || q.qtype == RecordType::ANY {
                for &ip in &host.ipv4 {
                    answers.push(DnsRecord::new(
                        q.name.clone(),
                        self.node_ttl_secs,
                        RData::A(ip),
                    ));
                }
            }
            if q.qtype == RecordType::AAAA || q.qtype == RecordType::ANY {
                for &ip in &host.ipv6 {
                    answers.push(DnsRecord::new(
                        q.name.clone(),
                        self.node_ttl_secs,
                        RData::AAAA(ip),
                    ));
                }
            }
            return ClusterResolution::Answered(build_response(
                query.header.id,
                true,
                rd,
                ra && rd,
                cd,
                RCode::NoError,
                q.clone(),
                answers,
                Vec::new(),
                Vec::new(),
                query.edns.is_some(),
            ));
        }

        ClusterResolution::Fallthrough
    }

    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    fn resolve_cluster_domain(
        &self,
        id: u16,
        rd: bool,
        cd: bool,
        ra: bool,
        q: &DnsQuestion,
        qname: &DnsName,
        client_edns: Option<Edns0Opt>,
    ) -> ClusterResolution {
        let with_edns = client_edns.is_some();
        if let Some(owner) = self.owners.get(qname) {
            // CNAME (`ExternalName` Service)
            if let Some(target) = &owner.cname {
                let cname_rr =
                    DnsRecord::new(q.name.clone(), owner.ttl, RData::CNAME(target.clone()));
                if q.qtype == RecordType::CNAME || q.qtype == RecordType::ANY {
                    return ClusterResolution::Answered(build_response(
                        id,
                        true,
                        rd,
                        ra,
                        cd,
                        RCode::NoError,
                        q.clone(),
                        vec![cname_rr],
                        Vec::new(),
                        Vec::new(),
                        with_edns,
                    ));
                }
                if q.qtype == RecordType::A || q.qtype == RecordType::AAAA {
                    // Chase inside cluster/hosts first.
                    let mut answers = vec![cname_rr.clone()];
                    let mut cur = target.to_canonical();
                    let mut hit_internal = false;
                    for _ in 0..MAX_INTERNAL_CNAME_HOPS {
                        if let Some(next_owner) = self.owners.get(&cur) {
                            hit_internal = true;
                            if let Some(next_cname) = &next_owner.cname {
                                answers.push(DnsRecord::new(
                                    cur.clone(),
                                    next_owner.ttl,
                                    RData::CNAME(next_cname.clone()),
                                ));
                                cur = next_cname.to_canonical();
                                continue;
                            }
                            self.append_addrs(&cur, next_owner, q.qtype, &mut answers);
                            break;
                        }
                        if let Some(h) = self.hosts_forward.get(&cur) {
                            hit_internal = true;
                            if q.qtype == RecordType::A {
                                for &ip in &h.ipv4 {
                                    answers.push(DnsRecord::new(
                                        cur.clone(),
                                        self.node_ttl_secs,
                                        RData::A(ip),
                                    ));
                                }
                            } else {
                                for &ip in &h.ipv6 {
                                    answers.push(DnsRecord::new(
                                        cur.clone(),
                                        self.node_ttl_secs,
                                        RData::AAAA(ip),
                                    ));
                                }
                            }
                            break;
                        }
                        break;
                    }
                    if hit_internal {
                        let auth = if answers.len() == 1 {
                            vec![self.soa_record()]
                        } else {
                            Vec::new()
                        };
                        return ClusterResolution::Answered(build_response(
                            id,
                            true,
                            rd,
                            ra,
                            cd,
                            RCode::NoError,
                            q.clone(),
                            answers,
                            auth,
                            Vec::new(),
                            with_edns,
                        ));
                    }
                    if !cur.is_subdomain_of(&self.domain) {
                        return ClusterResolution::ChaseExternalCname {
                            query_id: id,
                            rd,
                            cd,
                            question: q.clone(),
                            cname_record: cname_rr,
                            target: cur,
                            qtype: q.qtype,
                            client_edns,
                        };
                    }
                }
                return ClusterResolution::Answered(build_response(
                    id,
                    true,
                    rd,
                    ra,
                    cd,
                    RCode::NoError,
                    q.clone(),
                    vec![cname_rr],
                    Vec::new(),
                    Vec::new(),
                    with_edns,
                ));
            }

            let mut answers = Vec::new();
            let mut additionals = Vec::new();

            if *qname == self.domain && (q.qtype == RecordType::SOA || q.qtype == RecordType::ANY) {
                answers.push(self.soa_record());
            }
            if !owner.ns.is_empty() && (q.qtype == RecordType::NS || q.qtype == RecordType::ANY) {
                for ns in &owner.ns {
                    answers.push(DnsRecord::new(
                        q.name.clone(),
                        owner.ttl,
                        RData::NS(ns.clone()),
                    ));
                }
                if let Some(ns_owner) = self.owners.get(&self.ns_name) {
                    for &ip in &ns_owner.ipv4 {
                        additionals.push(DnsRecord::new(
                            self.ns_name.clone(),
                            ns_owner.ttl,
                            RData::A(ip),
                        ));
                    }
                }
            }
            if q.qtype == RecordType::A || q.qtype == RecordType::AAAA || q.qtype == RecordType::ANY
            {
                self.append_addrs(&q.name, owner, q.qtype, &mut answers);
            }
            if !owner.txt.is_empty() && (q.qtype == RecordType::TXT || q.qtype == RecordType::ANY) {
                for t in &owner.txt {
                    answers.push(DnsRecord::new(
                        q.name.clone(),
                        owner.ttl,
                        RData::TXT(vec![t.clone()]),
                    ));
                }
            }
            if !owner.srv.is_empty() && (q.qtype == RecordType::SRV || q.qtype == RecordType::ANY) {
                let mut seen_glue: FxHashSet<(DnsName, IpAddr)> = FxHashSet::default();
                for s in &owner.srv {
                    answers.push(DnsRecord::new(
                        q.name.clone(),
                        owner.ttl,
                        RData::SRV {
                            priority: s.priority,
                            weight: s.weight,
                            port: s.port,
                            target: s.target.clone(),
                        },
                    ));
                    for &ip in &s.glue_v4 {
                        if seen_glue.insert((s.target.clone(), IpAddr::V4(ip))) {
                            additionals.push(DnsRecord::new(
                                s.target.clone(),
                                owner.ttl,
                                RData::A(ip),
                            ));
                        }
                    }
                    for &ip in &s.glue_v6 {
                        if seen_glue.insert((s.target.clone(), IpAddr::V6(ip))) {
                            additionals.push(DnsRecord::new(
                                s.target.clone(),
                                owner.ttl,
                                RData::AAAA(ip),
                            ));
                        }
                    }
                }
            }

            let authorities = if answers.is_empty() {
                vec![self.soa_record()]
            } else {
                Vec::new()
            };
            return ClusterResolution::Answered(build_response(
                id,
                true,
                rd,
                ra,
                cd,
                RCode::NoError,
                q.clone(),
                answers,
                authorities,
                additionals,
                with_edns,
            ));
        }

        // Empty non-terminal -> NODATA (RFC 4592)
        if self.empty_non_terminals.contains(qname) {
            return ClusterResolution::Answered(build_response(
                id,
                true,
                rd,
                ra,
                cd,
                RCode::NoError,
                q.clone(),
                Vec::new(),
                vec![self.soa_record()],
                Vec::new(),
                with_edns,
            ));
        }

        // `pods insecure` O(1) synthesis: `<ip-dashed>.<ns>.pod.<cluster-domain>`
        if self.pods_mode == PodsMode::Insecure
            && let Some(ip) = self.parse_pod_hostname(qname)
        {
            let mut answers = Vec::new();
            match ip {
                IpAddr::V4(v4) if q.qtype == RecordType::A || q.qtype == RecordType::ANY => {
                    answers.push(DnsRecord::new(q.name.clone(), self.ttl_secs, RData::A(v4)));
                }
                IpAddr::V6(v6) if q.qtype == RecordType::AAAA || q.qtype == RecordType::ANY => {
                    answers.push(DnsRecord::new(
                        q.name.clone(),
                        self.ttl_secs,
                        RData::AAAA(v6),
                    ));
                }
                _ => {}
            }
            let authorities = if answers.is_empty() {
                vec![self.soa_record()]
            } else {
                Vec::new()
            };
            return ClusterResolution::Answered(build_response(
                id,
                true,
                rd,
                ra,
                cd,
                RCode::NoError,
                q.clone(),
                answers,
                authorities,
                Vec::new(),
                with_edns,
            ));
        }

        // Unknown name inside cluster.local -> NXDOMAIN + SOA
        ClusterResolution::Answered(build_response(
            id,
            true,
            rd,
            ra,
            cd,
            RCode::NxDomain,
            q.clone(),
            Vec::new(),
            vec![self.soa_record()],
            Vec::new(),
            with_edns,
        ))
    }

    fn append_addrs(
        &self,
        owner_name: &DnsName,
        owner: &ClusterOwnerData,
        qtype: RecordType,
        answers: &mut Vec<DnsRecord>,
    ) {
        if (qtype == RecordType::A || qtype == RecordType::ANY) && !owner.ipv4.is_empty() {
            let start = if owner.ipv4.len() > 1 {
                self.rr_cursor.fetch_add(1, Ordering::Relaxed) % owner.ipv4.len()
            } else {
                0
            };
            for i in 0..owner.ipv4.len() {
                let ip = owner.ipv4[(start + i) % owner.ipv4.len()];
                answers.push(DnsRecord::new(owner_name.clone(), owner.ttl, RData::A(ip)));
            }
        }
        if (qtype == RecordType::AAAA || qtype == RecordType::ANY) && !owner.ipv6.is_empty() {
            let start = if owner.ipv6.len() > 1 {
                self.rr_cursor.fetch_add(1, Ordering::Relaxed) % owner.ipv6.len()
            } else {
                0
            };
            for i in 0..owner.ipv6.len() {
                let ip = owner.ipv6[(start + i) % owner.ipv6.len()];
                answers.push(DnsRecord::new(
                    owner_name.clone(),
                    owner.ttl,
                    RData::AAAA(ip),
                ));
            }
        }
    }

    fn parse_pod_hostname(&self, qname: &DnsName) -> Option<IpAddr> {
        if !qname.is_subdomain_of(&self.pod_suffix) {
            return None;
        }
        let q_labels: SmallVec<[&[u8]; 8]> = qname.labels().collect();
        let pod_labels_len = self.pod_suffix.labels().count();
        // Expect exactly `<ip-dashed>.<namespace>.pod.<cluster-domain>`
        if q_labels.len() != pod_labels_len + 2 {
            return None;
        }
        let ip_bytes = q_labels[0];
        let ip_str = std::str::from_utf8(ip_bytes).ok()?;
        let dashed_v4 = ip_str.replace('-', ".");
        if let Ok(v4) = dashed_v4.parse::<Ipv4Addr>() {
            return Some(IpAddr::V4(v4));
        }
        let dashed_v6 = ip_str.replace('-', ":");
        dashed_v6.parse::<Ipv6Addr>().ok().map(IpAddr::V6)
    }

    fn soa_record(&self) -> DnsRecord {
        DnsRecord::new(self.domain.clone(), 30, self.soa_rdata.clone())
    }
}

fn normalize_dns_name(raw: &str) -> Result<DnsName, GslbError> {
    let trimmed = raw.trim().trim_end_matches('.').to_ascii_lowercase();
    let name = DnsName::from_str(&trimmed)?;
    Ok(name.to_canonical())
}

fn insert_ents(ents: &mut FxHashSet<DnsName>, fqdn: &DnsName, origin: &DnsName) {
    let mut cur = fqdn.parent();
    while let Some(anc) = cur {
        if anc == *origin || !anc.is_subdomain_of(origin) {
            break;
        }
        ents.insert(anc.clone());
        cur = anc.parent();
    }
}

fn push_ptr(map: &mut FxHashMap<IpAddr, SmallVec<[DnsName; 2]>>, ip: IpAddr, target: &DnsName) {
    let entry = map.entry(ip).or_default();
    if !entry.contains(target) && entry.len() < 8 {
        entry.push(target.clone());
    }
}

fn build_srv_owner(svc_fqdn: &DnsName, port_name: &str, protocol: &str) -> Option<DnsName> {
    let pname = port_name.trim().to_ascii_lowercase();
    let proto = protocol.trim().to_ascii_lowercase();
    if pname.is_empty() || proto.is_empty() {
        return None;
    }
    let p_lbl = format!("_{pname}");
    let proto_lbl = format!("_{proto}");
    svc_fqdn
        .prepend_label(proto_lbl.as_bytes())
        .and_then(|n| n.prepend_label(p_lbl.as_bytes()))
        .ok()
}

fn parse_reverse_ptr_ip(qname: &DnsName) -> Option<IpAddr> {
    let labels: SmallVec<[&[u8]; 36]> = qname.labels().collect();
    if labels.len() == 6
        && labels[4].eq_ignore_ascii_case(b"in-addr")
        && labels[5].eq_ignore_ascii_case(b"arpa")
    {
        let d = std::str::from_utf8(labels[0]).ok()?.parse::<u8>().ok()?;
        let c = std::str::from_utf8(labels[1]).ok()?.parse::<u8>().ok()?;
        let b = std::str::from_utf8(labels[2]).ok()?.parse::<u8>().ok()?;
        let a = std::str::from_utf8(labels[3]).ok()?.parse::<u8>().ok()?;
        return Some(IpAddr::V4(Ipv4Addr::new(a, b, c, d)));
    }
    if labels.len() == 34
        && labels[32].eq_ignore_ascii_case(b"ip6")
        && labels[33].eq_ignore_ascii_case(b"arpa")
    {
        let mut bytes = [0u8; 16];
        for (i, slot) in bytes.iter_mut().enumerate() {
            let hi = hex_nibble(labels[31 - i * 2])?;
            let lo = hex_nibble(labels[30 - i * 2])?;
            *slot = (hi << 4) | lo;
        }
        return Some(IpAddr::V6(Ipv6Addr::from(bytes)));
    }
    None
}

fn hex_nibble(lbl: &[u8]) -> Option<u8> {
    if lbl.len() != 1 {
        return None;
    }
    match lbl[0] {
        b'0'..=b'9' => Some(lbl[0] - b'0'),
        b'a'..=b'f' => Some(lbl[0] - b'a' + 10),
        b'A'..=b'F' => Some(lbl[0] - b'A' + 10),
        _ => None,
    }
}

#[allow(clippy::too_many_arguments, clippy::fn_params_excessive_bools)]
fn build_response(
    id: u16,
    aa: bool,
    rd: bool,
    ra: bool,
    cd: bool,
    rcode: RCode,
    question: DnsQuestion,
    answers: Vec<DnsRecord>,
    authorities: Vec<DnsRecord>,
    mut additionals: Vec<DnsRecord>,
    with_edns: bool,
) -> DnsMessage {
    let edns = if with_edns {
        Some(Edns0Opt {
            udp_payload_size: CLUSTER_EDNS_UDP_SIZE,
            extended_rcode: 0,
            version: 0,
            do_bit: false,
            options: Vec::new(),
        })
    } else {
        None
    };
    let ar_count =
        u16::try_from(additionals.len().saturating_add(usize::from(with_edns))).unwrap_or(u16::MAX);
    // Keep additionals clean; OPT is encoded from `edns` by `encode_message_into`.
    let _ = &mut additionals;
    DnsMessage {
        header: DnsHeader {
            id,
            qr: true,
            opcode: Opcode::Query,
            aa,
            tc: false,
            rd,
            ra,
            z: false,
            ad: false,
            cd,
            rcode,
            qd_count: 1,
            an_count: u16::try_from(answers.len()).unwrap_or(u16::MAX),
            ns_count: u16::try_from(authorities.len()).unwrap_or(u16::MAX),
            ar_count,
        },
        questions: vec![question],
        answers,
        authorities,
        additionals,
        edns,
    }
}
