//! Pure translator compiling Kubernetes `Gateway`, `HTTPRoute`, `NozdormuDnsZone`, and
//! `NozdormuGslbPool` resources into a complete [`DnsClusterSnapshot`].

use std::collections::{BTreeMap, HashMap};
use std::net::{Ipv4Addr, Ipv6Addr};

use nozdormu_proto::{
    DnsClusterSnapshot, DnsRecordConfig, DnsRecordData, DnsRecordId, DnsZoneConfig, DnsZoneId,
    GslbEndpoint, GslbPoolConfig, GslbPoolId, HealthCheckConfig, Revision, TenantId,
    canonicalize_origin,
};

use crate::models::{DnsGateway, DnsHttpRoute, NozdormuDnsZone, NozdormuGslbPool};

type VipPair = (Vec<Ipv4Addr>, Vec<Ipv6Addr>);

/// Input bundle of watched Kubernetes objects passed into [`DnsK8sTranslator::translate`].
#[derive(Debug, Default, Clone)]
pub struct DnsClusterInput {
    /// Watched Gateway API `Gateway` objects.
    pub gateways: Vec<DnsGateway>,
    /// Watched Gateway API `HTTPRoute` objects.
    pub http_routes: Vec<DnsHttpRoute>,
    /// Watched `NozdormuDnsZone` CRDs.
    pub zones: Vec<NozdormuDnsZone>,
    /// Watched `NozdormuGslbPool` CRDs.
    pub gslb_pools: Vec<NozdormuGslbPool>,
}

/// Configuration knobs for [`DnsK8sTranslator`].
#[derive(Debug, Clone)]
pub struct DnsTranslatorConfig {
    /// Fallback authoritative zone origin when no `NozdormuDnsZone` matches an `HTTPRoute` host.
    pub default_zone_origin: Option<String>,
    /// Default record TTL in seconds.
    pub default_ttl: u32,
    /// Emit RFC 9460 `HTTPS(alpn=["h3","h2"])` records automatically for `HTTPRoute` hosts.
    pub enable_https_alpn_h3: bool,
}

impl Default for DnsTranslatorConfig {
    fn default() -> Self {
        Self {
            default_zone_origin: None,
            default_ttl: 60,
            enable_https_alpn_h3: true,
        }
    }
}

/// Stateless translator from Kubernetes resources to [`DnsClusterSnapshot`].
#[derive(Debug, Default)]
pub struct DnsK8sTranslator;

impl DnsK8sTranslator {
    /// Synthesizes a complete [`DnsClusterSnapshot`] containing authoritative `A`, `AAAA`,
    /// RFC 9460 `HTTPS(alpn=h3,h2)`, multi-cluster `GSLB`, and ACME `DNS-01` `TXT` records.
    #[must_use]
    #[allow(clippy::too_many_lines)]
    pub fn translate(
        input: &DnsClusterInput,
        cfg: &DnsTranslatorConfig,
        revision: u64,
    ) -> DnsClusterSnapshot {
        let tenant = TenantId::new("kubernetes");
        let mut zones_by_origin: BTreeMap<String, DnsZoneConfig> = BTreeMap::new();
        let mut https_enabled_by_origin: HashMap<String, bool> = HashMap::new();
        let mut records = Vec::new();
        let mut gslb_pools = Vec::new();
        let mut rec_seq: u64 = 1;

        let mut next_rec_id = |prefix: &str| {
            let id = DnsRecordId::new(format!("{prefix}-{rec_seq}"));
            rec_seq = rec_seq.saturating_add(1);
            id
        };

        // 1. Seed declared NozdormuDnsZones + static records + ACME DNS-01 TXT challenges.
        for z in &input.zones {
            let origin = canonicalize_origin(&z.spec.origin);
            let zone_id = DnsZoneId::new(format!("zone:{origin}"));
            let primary_ns = z
                .spec
                .primary_ns
                .clone()
                .unwrap_or_else(|| format!("ns1.{origin}"));
            let admin_mbox = z
                .spec
                .admin_mbox
                .clone()
                .unwrap_or_else(|| format!("hostmaster.{origin}"));
            let ns_records = if z.spec.ns_records.is_empty() {
                vec![primary_ns.clone()]
            } else {
                z.spec.ns_records.clone()
            };
            let enable_https = z.spec.enable_https_svcb.unwrap_or(cfg.enable_https_alpn_h3);
            https_enabled_by_origin.insert(origin.clone(), enable_https);

            let serial = u32::try_from(revision.max(1)).unwrap_or(u32::MAX);
            zones_by_origin.insert(
                origin.clone(),
                DnsZoneConfig {
                    id: zone_id.clone(),
                    tenant_id: tenant.clone(),
                    origin: origin.clone(),
                    primary_ns,
                    admin_mbox,
                    soa_serial: serial,
                    refresh_secs: 3600,
                    retry_secs: 600,
                    expire_secs: 86_400,
                    minimum_ttl_secs: 60,
                    ns_records,
                    dnssec_enabled: false,
                    enabled: true,
                },
            );

            let zone_ttl = z.spec.default_ttl.unwrap_or(cfg.default_ttl);
            for sr in &z.spec.static_records {
                let data = match sr.record_type.to_ascii_uppercase().as_str() {
                    "A" => sr.value.parse::<Ipv4Addr>().ok().map(DnsRecordData::A),
                    "AAAA" => sr.value.parse::<Ipv6Addr>().ok().map(DnsRecordData::AAAA),
                    "CNAME" => Some(DnsRecordData::CNAME(sr.value.clone())),
                    "TXT" => Some(DnsRecordData::TXT(vec![sr.value.clone()])),
                    _ => None,
                };
                if let Some(data) = data {
                    records.push(DnsRecordConfig {
                        id: next_rec_id("static"),
                        zone_id: zone_id.clone(),
                        tenant_id: tenant.clone(),
                        name: relative_name(&sr.name, &origin),
                        ttl: sr.ttl.unwrap_or(zone_ttl),
                        geo_view: None,
                        asn_filter: Vec::new(),
                        enabled: true,
                        data,
                    });
                }
            }

            // Live ACME DNS-01 `_acme-challenge` TXT records.
            for ch in &z.spec.acme_txt_challenges {
                records.push(DnsRecordConfig {
                    id: next_rec_id("acme-txt"),
                    zone_id: zone_id.clone(),
                    tenant_id: tenant.clone(),
                    name: relative_name(&ch.name, &origin),
                    ttl: ch.ttl.unwrap_or(60),
                    geo_view: None,
                    asn_filter: Vec::new(),
                    enabled: true,
                    data: DnsRecordData::TXT(vec![ch.value.clone()]),
                });
            }
        }

        // Helper to resolve or auto-create zone for an FQDN.
        let ensure_zone = |fqdn: &str,
                           hint: Option<&str>,
                           zones: &mut BTreeMap<String, DnsZoneConfig>,
                           https_map: &mut HashMap<String, bool>|
         -> Option<(DnsZoneId, String, bool)> {
            let norm = canonicalize_origin(fqdn);
            if let Some(h) = hint {
                let h_norm = canonicalize_origin(h);
                if let Some(z) = zones.get(&h_norm) {
                    let https_on = *https_map.get(&h_norm).unwrap_or(&cfg.enable_https_alpn_h3);
                    return Some((z.id.clone(), h_norm, https_on));
                }
            }
            let best = zones
                .keys()
                .filter(|origin| norm == **origin || norm.ends_with(&format!(".{origin}")))
                .max_by_key(|o| o.len())
                .cloned();
            if let Some(origin) = best {
                let z = zones.get(&origin)?;
                let https_on = *https_map.get(&origin).unwrap_or(&cfg.enable_https_alpn_h3);
                return Some((z.id.clone(), origin, https_on));
            }
            let fallback_origin = hint
                .map(canonicalize_origin)
                .or_else(|| cfg.default_zone_origin.as_deref().map(canonicalize_origin))?;
            let zone_id = DnsZoneId::new(format!("zone:{fallback_origin}"));
            let serial = u32::try_from(revision.max(1)).unwrap_or(u32::MAX);
            zones.insert(
                fallback_origin.clone(),
                DnsZoneConfig {
                    id: zone_id.clone(),
                    tenant_id: tenant.clone(),
                    origin: fallback_origin.clone(),
                    primary_ns: format!("ns1.{fallback_origin}"),
                    admin_mbox: format!("hostmaster.{fallback_origin}"),
                    soa_serial: serial,
                    refresh_secs: 3600,
                    retry_secs: 600,
                    expire_secs: 86_400,
                    minimum_ttl_secs: 60,
                    ns_records: vec![format!("ns1.{fallback_origin}")],
                    dnssec_enabled: false,
                    enabled: true,
                },
            );
            https_map.insert(fallback_origin.clone(), cfg.enable_https_alpn_h3);
            Some((zone_id, fallback_origin, cfg.enable_https_alpn_h3))
        };

        // 2. Index Gateway VIP addresses (`(ns, name) -> (v4s, v6s)`).
        let mut gw_vips: HashMap<(&str, &str), VipPair> = HashMap::new();
        for gw in &input.gateways {
            let ns = gw.metadata.namespace.as_deref().unwrap_or("default");
            let mut v4s = Vec::new();
            let mut v6s = Vec::new();
            for addr in &gw.status.addresses {
                if let Ok(v4) = addr.value.parse::<Ipv4Addr>() {
                    v4s.push(v4);
                } else if let Ok(v6) = addr.value.parse::<Ipv6Addr>() {
                    v6s.push(v6);
                }
            }
            if !v4s.is_empty() || !v6s.is_empty() {
                gw_vips.insert((ns, gw.metadata.name.as_str()), (v4s, v6s));
            }
        }

        // 3. Synthesize A, AAAA, and RFC 9460 HTTPS(alpn=h3,h2) records for HTTPRoute hostnames.
        for hr in &input.http_routes {
            let r_ns = hr.metadata.namespace.as_deref().unwrap_or("default");
            let mut v4_all = Vec::new();
            let mut v6_all = Vec::new();
            for pref in &hr.spec.parent_refs {
                let gw_ns = pref.namespace.as_deref().unwrap_or(r_ns);
                if let Some((v4s, v6s)) = gw_vips.get(&(gw_ns, pref.name.as_str())) {
                    for v4 in v4s {
                        if !v4_all.contains(v4) {
                            v4_all.push(*v4);
                        }
                    }
                    for v6 in v6s {
                        if !v6_all.contains(v6) {
                            v6_all.push(*v6);
                        }
                    }
                }
            }
            if v4_all.is_empty() && v6_all.is_empty() {
                continue;
            }
            for hostname in &hr.spec.hostnames {
                let Some((zone_id, origin, https_on)) = ensure_zone(
                    hostname,
                    None,
                    &mut zones_by_origin,
                    &mut https_enabled_by_origin,
                ) else {
                    continue;
                };
                let rel = relative_name(hostname, &origin);
                for &v4 in &v4_all {
                    records.push(DnsRecordConfig {
                        id: next_rec_id("gw-a"),
                        zone_id: zone_id.clone(),
                        tenant_id: tenant.clone(),
                        name: rel.clone(),
                        ttl: cfg.default_ttl,
                        geo_view: None,
                        asn_filter: Vec::new(),
                        enabled: true,
                        data: DnsRecordData::A(v4),
                    });
                }
                for &v6 in &v6_all {
                    records.push(DnsRecordConfig {
                        id: next_rec_id("gw-aaaa"),
                        zone_id: zone_id.clone(),
                        tenant_id: tenant.clone(),
                        name: rel.clone(),
                        ttl: cfg.default_ttl,
                        geo_view: None,
                        asn_filter: Vec::new(),
                        enabled: true,
                        data: DnsRecordData::AAAA(v6),
                    });
                }
                if https_on {
                    records.push(DnsRecordConfig {
                        id: next_rec_id("gw-https"),
                        zone_id,
                        tenant_id: tenant.clone(),
                        name: rel,
                        ttl: cfg.default_ttl,
                        geo_view: None,
                        asn_filter: Vec::new(),
                        enabled: true,
                        data: DnsRecordData::HTTPS {
                            priority: 1,
                            target: ".".to_owned(),
                            alpn: vec!["h3".to_owned(), "h2".to_owned()],
                            port: None,
                            ipv4_hints: v4_all.clone(),
                            ipv6_hints: v6_all.clone(),
                        },
                    });
                }
            }
        }

        // 4. Synthesize GslbPoolConfigs + GslbPool DNS records from NozdormuGslbPool CRDs.
        for gp in &input.gslb_pools {
            let p_ns = gp.metadata.namespace.as_deref().unwrap_or("default");
            let pool_id = GslbPoolId::new(format!("k8s:{p_ns}/{}", gp.metadata.name));
            let Some((zone_id, origin, _)) = ensure_zone(
                &gp.spec.fqdn,
                gp.spec.zone_origin.as_deref(),
                &mut zones_by_origin,
                &mut https_enabled_by_origin,
            ) else {
                continue;
            };
            let endpoints: Vec<GslbEndpoint> = gp
                .spec
                .endpoints
                .iter()
                .enumerate()
                .map(|(i, ep)| GslbEndpoint {
                    id: if ep.id.is_empty() {
                        format!("ep-{i}")
                    } else {
                        ep.id.clone()
                    },
                    ipv4: ep.ipv4.as_deref().and_then(|s| s.parse().ok()),
                    ipv6: ep.ipv6.as_deref().and_then(|s| s.parse().ok()),
                    node_id: None,
                    country: ep.country.clone(),
                    region: ep.region.clone(),
                    lat_e7: 0,
                    lon_e7: 0,
                    asns: Vec::new(),
                    isp_tags: Vec::new(),
                    weight: ep.weight.unwrap_or(100).max(1),
                    max_conns: 100_000,
                    probe_port: ep.probe_port,
                    probe_tls: false,
                    enabled: true,
                })
                .collect();
            let ttl_secs = gp.spec.ttl_secs.unwrap_or(30);
            gslb_pools.push(GslbPoolConfig {
                id: pool_id.clone(),
                tenant_id: tenant.clone(),
                endpoints,
                backup_pool_id: None,
                max_answers: gp.spec.max_answers.unwrap_or(2).max(1),
                ttl_secs,
                overload_threshold_bps: 9000,
                error_5xx_threshold_bps: 1000,
                health_check: HealthCheckConfig::default(),
                fail_open: true,
            });
            records.push(DnsRecordConfig {
                id: next_rec_id("gslb"),
                zone_id,
                tenant_id: tenant.clone(),
                name: relative_name(&gp.spec.fqdn, &origin),
                ttl: ttl_secs,
                geo_view: None,
                asn_filter: Vec::new(),
                enabled: true,
                data: DnsRecordData::GslbPool {
                    pool_id,
                    synthesize_https: gp.spec.synthesize_https.unwrap_or(cfg.enable_https_alpn_h3),
                    https_alpn: vec!["h3".to_owned(), "h2".to_owned()],
                    https_port: None,
                },
            });
        }

        DnsClusterSnapshot {
            revision: Revision::new(revision),
            zones: zones_by_origin.into_values().collect(),
            records,
            gslb_pools,
            dnssec_keys: Vec::new(),
            geo_overrides: Vec::new(),
            health: None,
        }
    }
}

fn relative_name(raw_name: &str, origin: &str) -> String {
    let trimmed = raw_name.trim().trim_end_matches('.').to_ascii_lowercase();
    if trimmed.is_empty() || trimmed == "@" || trimmed == origin {
        return "@".to_owned();
    }
    let suffix = format!(".{origin}");
    trimmed
        .strip_suffix(&suffix)
        .map_or(trimmed.clone(), str::to_owned)
}
