//! Multi-tier `GSLB` scheduler, circuit-breaker filtering, fallback/fail-open, and `HTTPS` synthesis.

use std::cmp::Ordering;
use std::hash::{Hash, Hasher};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use nozdormu_dns_geo::{GeoLookupRef, GeoLookupResult, haversine_km};
use nozdormu_dns_wire::{DnsName, DnsRecord, RData, RecordType, SvcbData};
use nozdormu_proto::{GslbEndpoint, GslbPoolConfig, GslbPoolId};
use rustc_hash::FxHasher;

use crate::metrics::EngineMetrics;
use crate::prober::ProberHealthMap;
use crate::snapshot::{GslbHealthIndex, ZoneSnapshot, build_svcb_params};

/// Distance bucket size in kilometers for Tier-3 spherical proximity scheduling.
const DISTANCE_BUCKET_KM: f64 = 50.0;

/// Fail-open degraded answer `TTL` cap in seconds.
const FAIL_OPEN_MAX_TTL_SECS: u32 = 15;

/// Address family / record type requested from a `GSLB` pool.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GslbQueryKind {
    /// `IPv4` address query (`A`).
    A,
    /// `IPv6` address query (`AAAA`).
    AAAA,
    /// Service binding query (`HTTPS`, Type 65).
    Https,
}

/// Outcome of scheduling a [`GslbPoolConfig`] for a specific [`GslbQueryKind`].
#[derive(Debug, Clone)]
pub enum ScheduleOutcome {
    /// Successfully scheduled `DNS` answer records.
    Answers {
        /// Synthesized `A`, `AAAA`, or `HTTPS` records (all carrying `owner`).
        records: Vec<DnsRecord>,
        /// Whether `Geo`/`ASN` attributes participated in routing (for `ECS` scope).
        geo_decision_used: bool,
    },
    /// Primary pool contains zero `enabled` endpoints supporting the queried address family.
    ///
    /// Must return `NODATA` immediately without invoking backup pools or fail-open.
    EmptyFamilyNoData,
    /// Primary and backup pools have zero healthy endpoints and `fail_open == false`.
    ServFail,
}

#[derive(Debug, Clone)]
struct Candidate<'a> {
    endpoint: &'a GslbEndpoint,
    tier1: u8,
    tier2: u8,
    dist_bucket: u64,
    load_score: f64,
    rtt_ms: u32,
    tie_hash: u64,
}

/// Schedules a `GSLB` pool for `owner` and `kind`.
#[allow(clippy::too_many_arguments)]
pub fn schedule_gslb_pool(
    snapshot: &ZoneSnapshot,
    health_index: &GslbHealthIndex,
    prober_health: &ProberHealthMap,
    metrics: &EngineMetrics,
    pool_id: &GslbPoolId,
    owner: &DnsName,
    kind: GslbQueryKind,
    geo: &GeoLookupResult,
    target_ip: IpAddr,
    synthesize_https: bool,
    https_alpn: &[String],
    https_port: Option<u16>,
) -> ScheduleOutcome {
    schedule_gslb_pool_ref(
        snapshot,
        health_index,
        prober_health,
        metrics,
        pool_id,
        owner,
        kind,
        &geo.as_ref(),
        target_ip,
        synthesize_https,
        https_alpn,
        https_port,
    )
}

/// Schedules a `GSLB` pool for `owner` and `kind` using a zero-allocation [`GeoLookupRef`].
#[allow(clippy::too_many_arguments)]
pub fn schedule_gslb_pool_ref(
    snapshot: &ZoneSnapshot,
    health_index: &GslbHealthIndex,
    prober_health: &ProberHealthMap,
    metrics: &EngineMetrics,
    pool_id: &GslbPoolId,
    owner: &DnsName,
    kind: GslbQueryKind,
    geo: &GeoLookupRef<'_>,
    target_ip: IpAddr,
    synthesize_https: bool,
    https_alpn: &[String],
    https_port: Option<u16>,
) -> ScheduleOutcome {
    let Some(primary_pool) = snapshot.gslb_pools.get(pool_id) else {
        return ScheduleOutcome::EmptyFamilyNoData;
    };

    if kind == GslbQueryKind::Https && !synthesize_https {
        return ScheduleOutcome::EmptyFamilyNoData;
    }

    // Pre-check: only schedule if primary pool has at least one enabled endpoint supporting `kind`.
    let primary_supporting: Vec<&GslbEndpoint> = primary_pool
        .endpoints
        .iter()
        .filter(|ep| ep.enabled && supports_kind(ep, kind))
        .collect();
    if primary_supporting.is_empty() {
        return ScheduleOutcome::EmptyFamilyNoData;
    }

    let primary_healthy = filter_healthy_candidates(
        primary_pool,
        &primary_supporting,
        health_index,
        prober_health,
        geo,
        target_ip,
    );

    if !primary_healthy.is_empty() {
        let selected = select_top_candidates(primary_healthy, primary_pool.max_answers.max(1));
        let geo_used = did_geo_participate(primary_pool, geo);
        let records = build_records(
            owner,
            kind,
            primary_pool.ttl_secs,
            &selected,
            https_alpn,
            https_port,
        );
        return ScheduleOutcome::Answers {
            records,
            geo_decision_used: geo_used,
        };
    }

    // Fallback to configured `backup_pool_id` when all primary endpoints are unhealthy/overloaded.
    if let Some(backup_id) = &primary_pool.backup_pool_id
        && let Some(backup_pool) = snapshot.gslb_pools.get(backup_id)
    {
        let backup_supporting: Vec<&GslbEndpoint> = backup_pool
            .endpoints
            .iter()
            .filter(|ep| ep.enabled && supports_kind(ep, kind))
            .collect();
        let backup_healthy = filter_healthy_candidates(
            backup_pool,
            &backup_supporting,
            health_index,
            prober_health,
            geo,
            target_ip,
        );
        if !backup_healthy.is_empty() {
            metrics
                .gslb_backup_fallback_total
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let selected = select_top_candidates(backup_healthy, backup_pool.max_answers.max(1));
            let geo_used = did_geo_participate(backup_pool, geo);
            let records = build_records(
                owner,
                kind,
                backup_pool.ttl_secs,
                &selected,
                https_alpn,
                https_port,
            );
            return ScheduleOutcome::Answers {
                records,
                geo_decision_used: geo_used,
            };
        }
    }

    // Fail-open anti-avalanche protection: return all enabled primary endpoints with capped short TTL.
    if primary_pool.fail_open {
        metrics
            .gslb_fail_open_total
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let all_candidates: Vec<Candidate<'_>> = primary_supporting
            .into_iter()
            .map(|ep| build_candidate(primary_pool, ep, health_index, geo, target_ip))
            .collect();
        let selected = select_top_candidates(all_candidates.clone(), all_candidates.len().max(1));
        let geo_used = did_geo_participate(primary_pool, geo);
        let fail_open_ttl = primary_pool.ttl_secs.min(FAIL_OPEN_MAX_TTL_SECS);
        let records = build_records(
            owner,
            kind,
            fail_open_ttl,
            &selected,
            https_alpn,
            https_port,
        );
        return ScheduleOutcome::Answers {
            records,
            geo_decision_used: geo_used,
        };
    }

    ScheduleOutcome::ServFail
}

const fn supports_kind(ep: &GslbEndpoint, kind: GslbQueryKind) -> bool {
    match kind {
        GslbQueryKind::A => ep.ipv4.is_some(),
        GslbQueryKind::AAAA => ep.ipv6.is_some(),
        GslbQueryKind::Https => ep.ipv4.is_some() || ep.ipv6.is_some(),
    }
}

fn filter_healthy_candidates<'a>(
    pool: &GslbPoolConfig,
    supporting: &[&'a GslbEndpoint],
    health_index: &GslbHealthIndex,
    prober_health: &ProberHealthMap,
    geo: &GeoLookupRef<'_>,
    target_ip: IpAddr,
) -> Vec<Candidate<'a>> {
    let mut out = Vec::with_capacity(supporting.len());
    for &ep in supporting {
        let mesh = health_index.get_mesh_node(&ep.id);
        // Total isolation drain: exclude PoP when neither direct nor relayed egress is healthy
        // (anti-avalanche `fail_open` still catches the case where every PoP is isolated).
        if mesh.is_some_and(|m| m.all_egress_isolated) {
            continue;
        }
        let relay_rescued = mesh.is_some_and(|m| m.relay_rescued);
        if !prober_health.is_healthy(&pool.id, &ep.id) && !relay_rescued {
            continue;
        }
        if let Some(h) = health_index.get(&pool.id, &ep.id) {
            if !h.healthy && !relay_rescued {
                continue;
            }
            let effective_max = if h.max_conns > 0 {
                h.max_conns
            } else {
                ep.max_conns
            };
            if effective_max > 0
                && u128::from(h.active_conns).saturating_mul(10_000)
                    >= u128::from(effective_max)
                        .saturating_mul(u128::from(pool.overload_threshold_bps))
            {
                continue;
            }
            if h.error_5xx_rate_bps >= pool.error_5xx_threshold_bps && !relay_rescued {
                continue;
            }
        }
        out.push(build_candidate(pool, ep, health_index, geo, target_ip));
    }
    out
}

#[allow(
    clippy::cast_precision_loss,
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss
)]
fn build_candidate<'a>(
    pool: &GslbPoolConfig,
    ep: &'a GslbEndpoint,
    health_index: &GslbHealthIndex,
    geo: &GeoLookupRef<'_>,
    target_ip: IpAddr,
) -> Candidate<'a> {
    let asn_match = geo.asn.is_some_and(|asn| ep.asns.contains(&asn));
    let isp_match = geo
        .isp_tag
        .is_some_and(|tag| ep.isp_tags.iter().any(|t| t.eq_ignore_ascii_case(tag)));
    let tier1 = u8::from(asn_match) + u8::from(isp_match);

    let same_country_or_unset = match (geo.country, ep.country.as_deref()) {
        (Some(gc), Some(ec)) => gc.eq_ignore_ascii_case(ec),
        _ => true,
    };
    let region_match = same_country_or_unset
        && geo.region.is_some_and(|r| {
            ep.region
                .as_deref()
                .is_some_and(|er| er.eq_ignore_ascii_case(r))
        });
    let country_match = geo.country.is_some_and(|c| {
        ep.country
            .as_deref()
            .is_some_and(|ec| ec.eq_ignore_ascii_case(c))
    });
    let tier2 = if region_match {
        2
    } else {
        u8::from(country_match)
    };

    let dist_bucket = if let (Some(lat), Some(lon)) = (geo.latitude, geo.longitude) {
        let dist_km = haversine_km(lat, lon, ep.lat_degrees(), ep.lon_degrees());
        if dist_km.is_finite() {
            (dist_km.max(0.0) / DISTANCE_BUCKET_KM).floor() as u64
        } else {
            u64::MAX
        }
    } else {
        u64::MAX
    };

    let (active_conns, max_conns, mut rtt_ms) = match health_index.get(&pool.id, &ep.id) {
        Some(h) => {
            let max_c = if h.max_conns > 0 {
                h.max_conns
            } else {
                ep.max_conns
            };
            (h.active_conns, max_c, h.rtt_ms)
        }
        None => (0, ep.max_conns, 0),
    };

    let base_load_ratio = if max_conns > 0 {
        (active_conns as f64) / (max_conns as f64)
    } else {
        0.0
    };
    let (load_ratio, relay_penalty) = if let Some(mesh) = health_index.get_mesh_node(&ep.id) {
        // Use windlord Q0.16 early congestion as a load-ratio floor so ties shift before loss.
        let cong_ratio = f64::from(mesh.egress_cong_q16) / 65_535.0;
        let penalty = if mesh.relay_rescued {
            let bw_pen = if mesh.bottleneck_bw_kbps > 0 {
                (10_000.0 / f64::from(mesh.bottleneck_bw_kbps)).min(0.25)
            } else {
                0.05
            };
            rtt_ms = rtt_ms.saturating_add(mesh.effective_origin_cost_ms);
            0.15 + bw_pen
        } else {
            if rtt_ms == 0 {
                rtt_ms = mesh.effective_origin_cost_ms;
            }
            0.0
        };
        (base_load_ratio.max(cong_ratio), penalty)
    } else {
        (base_load_ratio, 0.0)
    };
    let weight = f64::from(ep.weight.max(1));
    let load_score = (load_ratio + relay_penalty + 0.01) / weight;

    let mut hasher = FxHasher::default();
    target_ip.hash(&mut hasher);
    ep.id.hash(&mut hasher);
    let tie_hash = hasher.finish();

    Candidate {
        endpoint: ep,
        tier1,
        tier2,
        dist_bucket,
        load_score,
        rtt_ms,
        tie_hash,
    }
}

fn select_top_candidates(
    mut candidates: Vec<Candidate<'_>>,
    max_answers: usize,
) -> Vec<&GslbEndpoint> {
    candidates.sort_by(compare_candidates);
    candidates
        .into_iter()
        .take(max_answers)
        .map(|c| c.endpoint)
        .collect()
}

fn compare_candidates(a: &Candidate<'_>, b: &Candidate<'_>) -> Ordering {
    b.tier1
        .cmp(&a.tier1)
        .then_with(|| b.tier2.cmp(&a.tier2))
        .then_with(|| a.dist_bucket.cmp(&b.dist_bucket))
        .then_with(|| a.load_score.total_cmp(&b.load_score))
        .then_with(|| a.rtt_ms.cmp(&b.rtt_ms))
        .then_with(|| a.tie_hash.cmp(&b.tie_hash))
        .then_with(|| a.endpoint.id.cmp(&b.endpoint.id))
}

fn did_geo_participate(pool: &GslbPoolConfig, geo: &GeoLookupRef<'_>) -> bool {
    if geo.is_empty() {
        return false;
    }
    pool.endpoints.iter().any(|ep| {
        !ep.asns.is_empty()
            || !ep.isp_tags.is_empty()
            || ep.country.is_some()
            || ep.region.is_some()
            || ep.lat_e7 != 0
            || ep.lon_e7 != 0
    })
}

fn build_records(
    owner: &DnsName,
    kind: GslbQueryKind,
    ttl: u32,
    endpoints: &[&GslbEndpoint],
    https_alpn: &[String],
    https_port: Option<u16>,
) -> Vec<DnsRecord> {
    match kind {
        GslbQueryKind::A => {
            let mut out = Vec::with_capacity(endpoints.len());
            let mut seen = Vec::with_capacity(endpoints.len());
            for ep in endpoints {
                if let Some(v4) = ep.ipv4
                    && !seen.contains(&v4)
                {
                    seen.push(v4);
                    out.push(DnsRecord::new(owner.clone(), ttl, RData::A(v4)));
                }
            }
            out
        }
        GslbQueryKind::AAAA => {
            let mut out = Vec::with_capacity(endpoints.len());
            let mut seen = Vec::with_capacity(endpoints.len());
            for ep in endpoints {
                if let Some(v6) = ep.ipv6
                    && !seen.contains(&v6)
                {
                    seen.push(v6);
                    out.push(DnsRecord::new(owner.clone(), ttl, RData::AAAA(v6)));
                }
            }
            out
        }
        GslbQueryKind::Https => {
            let mut v4_hints: Vec<Ipv4Addr> = Vec::with_capacity(endpoints.len());
            let mut v6_hints: Vec<Ipv6Addr> = Vec::with_capacity(endpoints.len());
            for ep in endpoints {
                if let Some(v4) = ep.ipv4
                    && !v4_hints.contains(&v4)
                {
                    v4_hints.push(v4);
                }
                if let Some(v6) = ep.ipv6
                    && !v6_hints.contains(&v6)
                {
                    v6_hints.push(v6);
                }
            }
            let alpn = if https_alpn.is_empty() {
                vec!["h3".to_owned(), "h2".to_owned()]
            } else {
                https_alpn.to_vec()
            };
            let params = build_svcb_params(&alpn, https_port, &v4_hints, &v6_hints);
            vec![DnsRecord::new(
                owner.clone(),
                ttl,
                RData::HTTPS(SvcbData {
                    priority: 1,
                    target_name: DnsName::root(),
                    params,
                }),
            )]
        }
    }
}

/// Computes the `RFC 7871` `ECS` response `scope_prefix_len`.
#[must_use]
pub fn compute_ecs_scope_prefix_len(
    address: IpAddr,
    source_prefix_len: u8,
    geo_decision_used: bool,
) -> u8 {
    if !geo_decision_used || source_prefix_len == 0 {
        return 0;
    }
    match address {
        IpAddr::V4(_) => source_prefix_len.min(24),
        IpAddr::V6(_) => source_prefix_len.min(48),
    }
}

/// Computes `RecordType` queries supported by a `GslbQueryKind`.
#[must_use]
pub const fn query_kind_from_rtype(rtype: RecordType) -> Option<GslbQueryKind> {
    match rtype {
        RecordType::A => Some(GslbQueryKind::A),
        RecordType::AAAA => Some(GslbQueryKind::AAAA),
        RecordType::HTTPS => Some(GslbQueryKind::Https),
        _ => None,
    }
}
