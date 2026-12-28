//! Immutable authoritative `ZoneSnapshot`, `GslbHealthIndex`, and transactional snapshot builder.

use std::collections::HashMap;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::str::FromStr;
use std::sync::Arc;

use nozdormu_dns_dnssec::{
    DEFAULT_DNSKEY_TTL, DNSSEC_ALG_ECDSAP256SHA256, DnssecKeyPair, ZoneSigningState,
};
use nozdormu_dns_geo::GeoOverrideEntry;
use nozdormu_dns_wire::{
    DnsKeyData, DnsName, DnsRecord, RData, RecordType, SvcbData, SvcbParam,
    next_parent_wire_offset, precompile_static_rrset_wire,
};
use nozdormu_proto::{
    DnsClusterSnapshot, DnsConfigDeltaOp, DnsRecordConfig, DnsRecordData, DnsRecordId,
    DnsRevisionEvent, DnsZoneConfig, DnsZoneId, EdgeDnssecKeyMaterial, GeoOverrideRule,
    GslbEndpointHealth, GslbHealthSnapshot, GslbPoolConfig, GslbPoolId, MeshGslbHealthSnapshotV1,
    MeshGslbNodeHealthDto, Revision,
};
use rustc_hash::{FxBuildHasher, FxHashMap, FxHashSet};

use crate::challenge::current_unix_secs;
use crate::error::GslbError;

/// Indexed authoritative record entry stored within a [`ZoneEntry`].
#[derive(Debug, Clone)]
pub struct StoredRecord {
    /// Original record identifier.
    pub id: DnsRecordId,
    /// Canonical owner domain name.
    pub owner: DnsName,
    /// Configured `TTL` in seconds.
    pub ttl: u32,
    /// Optional geo-view tag (lowercased for case-insensitive matching).
    pub geo_view: Option<String>,
    /// Optional client `ASN` filter list (empty matches any `ASN`).
    pub asn_filter: Vec<u32>,
    /// Resolved record payload ready for query evaluation.
    pub payload: StoredRecordPayload,
}

/// Normalized, wire-ready payload of a [`StoredRecord`].
#[derive(Debug, Clone)]
pub enum StoredRecordPayload {
    /// Static wire [`RData`] (`A`, `AAAA`, `CNAME`, `TXT`, `NS`, `MX`, `SRV`, `CAA`, `HTTPS`).
    Static(RData),
    /// Zone-apex flattening `ALIAS` binding to a `GSLB` pool or in-zone/in-engine target name.
    Alias {
        /// Optional normalized target domain name.
        target_name: Option<DnsName>,
        /// Optional `GSLB` pool identifier.
        gslb_pool_id: Option<GslbPoolId>,
    },
    /// Dynamic `GSLB` pool binding.
    GslbPool {
        /// Target `GSLB` pool identifier.
        pool_id: GslbPoolId,
        /// Whether `HTTPS` (`Type 65`) queries synthesize `ServiceMode` answers.
        synthesize_https: bool,
        /// Configured `ALPN` list (defaults to `["h3", "h2"]` when empty).
        https_alpn: Vec<String>,
        /// Optional alternative `HTTPS` port.
        https_port: Option<u16>,
    },
}

/// Precompiled wire Answer-section bytes for a pure-static `(owner, RRTYPE)` `RRset`
/// (`0xC00C` owner pointer to Question `QNAME` at offset `12`).
#[derive(Debug, Clone)]
pub struct PrecompiledRrset {
    /// Pre-encoded Answer section wire bytes.
    pub wire: Box<[u8]>,
    /// Number of resource records encoded in `wire`.
    pub an_count: u16,
}

/// All active authoritative records owned by a single canonical [`DnsName`] inside a zone.
#[derive(Debug, Clone, Default)]
pub struct OwnerRecordSet {
    /// Enabled records attached directly to this owner name.
    pub records: Vec<StoredRecord>,
    /// Precompiled `DO=0` Answer blocks when this owner contains exclusively unconditional
    /// static non-`CNAME` records.
    pub precompiled_static: Option<FxHashMap<RecordType, PrecompiledRrset>>,
}

/// Compiled authoritative zone ready for lock-free query execution.
#[derive(Debug, Clone)]
pub struct ZoneEntry {
    /// Original zone configuration.
    pub config: DnsZoneConfig,
    /// Canonical lowercase zone origin (`DnsName`).
    pub origin: DnsName,
    /// Pre-parsed `SOA` `MNAME`.
    pub primary_ns: DnsName,
    /// Pre-parsed `SOA` `RNAME`.
    pub admin_mbox: DnsName,
    /// Pre-parsed apex `NS` target hostnames.
    pub ns_targets: Vec<DnsName>,
    /// Records indexed by canonical owner [`DnsName`].
    pub owners: FxHashMap<DnsName, OwnerRecordSet>,
    /// Precompiled `DO=0` static Answer blocks for the zone apex (`SOA`, `NS`, and unconditional
    /// static apex records).
    pub apex_precompiled_static: Option<FxHashMap<RecordType, PrecompiledRrset>>,
    /// `RFC 4592` empty non-terminals (`ENT`s) strictly under `origin` that have descendants.
    pub empty_non_terminals: FxHashSet<DnsName>,
    /// `true` if at least one wildcard owner (`*.…`) exists in `owners`.
    pub has_wildcards: bool,
    /// Active `DNSSEC` signing state when `dnssec_enabled` and valid `KSK`/`ZSK` are present.
    pub signing_state: Option<Arc<ZoneSigningState>>,
}

impl ZoneEntry {
    /// Returns `true` if `canonical_qname` is guaranteed to resolve to `NXDOMAIN` in this zone
    /// (ignoring ephemeral `ACME` challenges).
    #[must_use]
    pub fn is_guaranteed_nxdomain(&self, canonical_qname: &DnsName) -> bool {
        if self.name_exists(canonical_qname) {
            return false;
        }
        if !self.has_wildcards {
            return true;
        }
        let ce = self.find_closest_encloser(canonical_qname);
        let Ok(wc) = ce.prepend_label(b"*") else {
            return true;
        };
        !self.owners.contains_key(&wc)
    }

    /// Finds the `RFC 4592` closest encloser of `canonical_qname` within this zone.
    #[must_use]
    pub fn find_closest_encloser(&self, canonical_qname: &DnsName) -> DnsName {
        let mut cursor = canonical_qname.parent();
        while let Some(anc) = cursor {
            if self.name_exists(&anc) {
                return anc;
            }
            if anc == self.origin || !anc.is_subdomain_of(&self.origin) {
                break;
            }
            cursor = anc.parent();
        }
        self.origin.clone()
    }
    /// Returns `true` if `name` is the zone apex, has explicit records, or is an empty non-terminal.
    #[must_use]
    pub fn name_exists(&self, name: &DnsName) -> bool {
        *name == self.origin
            || self.owners.contains_key(name)
            || self.empty_non_terminals.contains(name)
    }

    /// Collects all `RRTYPE`s present at `name` for `NSEC` bitmap construction.
    #[must_use]
    pub fn existing_types_at(
        &self,
        name: &DnsName,
        pools: &FxHashMap<GslbPoolId, GslbPoolConfig>,
    ) -> Vec<RecordType> {
        let mut types = Vec::new();
        if *name == self.origin {
            types.push(RecordType::SOA);
            if !self.ns_targets.is_empty() {
                types.push(RecordType::NS);
            }
            if self.config.dnssec_enabled && self.signing_state.is_some() {
                types.push(RecordType::DNSKEY);
            }
        }
        if let Some(owner_set) = self.owners.get(name) {
            for rec in &owner_set.records {
                match &rec.payload {
                    StoredRecordPayload::Static(rdata) => {
                        push_unique_rtype(&mut types, rdata.record_type());
                    }
                    StoredRecordPayload::Alias {
                        target_name,
                        gslb_pool_id,
                    } => {
                        if let Some(pool_id) = gslb_pool_id
                            && let Some(pool) = pools.get(pool_id)
                        {
                            if pool.endpoints.iter().any(|e| e.enabled && e.ipv4.is_some()) {
                                push_unique_rtype(&mut types, RecordType::A);
                            }
                            if pool.endpoints.iter().any(|e| e.enabled && e.ipv6.is_some()) {
                                push_unique_rtype(&mut types, RecordType::AAAA);
                            }
                            if pool
                                .endpoints
                                .iter()
                                .any(|e| e.enabled && (e.ipv4.is_some() || e.ipv6.is_some()))
                            {
                                push_unique_rtype(&mut types, RecordType::HTTPS);
                            }
                        }
                        if target_name.is_some() {
                            push_unique_rtype(&mut types, RecordType::A);
                            push_unique_rtype(&mut types, RecordType::AAAA);
                        }
                    }
                    StoredRecordPayload::GslbPool {
                        pool_id,
                        synthesize_https,
                        ..
                    } => {
                        if let Some(pool) = pools.get(pool_id) {
                            if pool.endpoints.iter().any(|e| e.enabled && e.ipv4.is_some()) {
                                push_unique_rtype(&mut types, RecordType::A);
                            }
                            if pool.endpoints.iter().any(|e| e.enabled && e.ipv6.is_some()) {
                                push_unique_rtype(&mut types, RecordType::AAAA);
                            }
                            if *synthesize_https
                                && pool
                                    .endpoints
                                    .iter()
                                    .any(|e| e.enabled && (e.ipv4.is_some() || e.ipv6.is_some()))
                            {
                                push_unique_rtype(&mut types, RecordType::HTTPS);
                            }
                        }
                    }
                }
            }
        }
        types
    }

    /// Synthesizes the authoritative `SOA` [`RData`] for this zone.
    #[must_use]
    pub fn soa_rdata(&self) -> RData {
        RData::SOA {
            mname: self.primary_ns.clone(),
            rname: self.admin_mbox.clone(),
            serial: self.config.soa_serial,
            refresh: self.config.refresh_secs,
            retry: self.config.retry_secs,
            expire: self.config.expire_secs,
            minimum: self.config.minimum_ttl_secs,
        }
    }

    /// Returns the `TTL` used for synthesized `SOA` records.
    #[must_use]
    pub const fn soa_ttl(&self) -> u32 {
        self.config.minimum_ttl_secs
    }

    /// Returns the `TTL` used for synthesized apex `NS` records.
    #[must_use]
    pub fn ns_ttl(&self) -> u32 {
        self.config.minimum_ttl_secs.max(300)
    }
}

fn push_unique_rtype(vec: &mut Vec<RecordType>, rtype: RecordType) {
    if !vec.contains(&rtype) {
        vec.push(rtype);
    }
}

/// Immutable atomic snapshot of all enabled authoritative zones, `GSLB` pools, and `DNSSEC` keys.
#[derive(Debug, Clone, Default)]
pub struct ZoneSnapshot {
    /// Applied control-plane DNS revision (`0` in standalone/initial state).
    pub revision: Revision,
    /// Enabled zones keyed by [`DnsZoneId`].
    pub zones: FxHashMap<DnsZoneId, ZoneEntry>,
    /// Longest-suffix lookup index mapping canonical zone origin [`DnsName`] to [`DnsZoneId`].
    pub zones_by_origin: FxHashMap<DnsName, DnsZoneId>,
    /// Zero-allocation wire-slice suffix index mapping canonical origin wire bytes to [`DnsZoneId`].
    zones_by_origin_wire: FxHashMap<Box<[u8]>, DnsZoneId>,
    /// All configured `GSLB` routing pools keyed by [`GslbPoolId`].
    pub gslb_pools: FxHashMap<GslbPoolId, GslbPoolConfig>,
}

impl ZoneSnapshot {
    /// Finds the enabled authoritative zone with the longest suffix match for `qname`.
    #[must_use]
    pub fn find_zone(&self, qname: &DnsName) -> Option<&ZoneEntry> {
        if qname.is_canonical() {
            self.find_zone_canonical_wire(qname.as_wire())
        } else {
            let canonical = qname.to_canonical();
            self.find_zone_canonical_wire(canonical.as_wire())
        }
    }

    /// Finds the enabled authoritative zone with the longest suffix match for an already
    /// ASCII-lowercased uncompressed `DNS` wire slice (`0` heap allocations).
    #[must_use]
    pub fn find_zone_canonical_wire(&self, canonical_wire: &[u8]) -> Option<&ZoneEntry> {
        let mut offset = 0usize;
        loop {
            let suffix = canonical_wire.get(offset..)?;
            if let Some(zone_id) = self.zones_by_origin_wire.get(suffix)
                && let Some(entry) = self.zones.get(zone_id)
            {
                return Some(entry);
            }
            let Some(next) = next_parent_wire_offset(canonical_wire, offset) else {
                break;
            };
            offset = next;
        }
        None
    }
}

/// Indexed view of the latest [`GslbHealthSnapshot`] and optional [`MeshGslbHealthSnapshotV1`]
/// pushed from the control plane.
#[derive(Debug, Clone, Default)]
pub struct GslbHealthIndex {
    /// Snapshot timestamp in Unix milliseconds.
    pub timestamp_ms: u64,
    /// Endpoint telemetry indexed by `(GslbPoolId, endpoint_id)`.
    pub by_endpoint: FxHashMap<(GslbPoolId, String), GslbEndpointHealth>,
    /// Zero-allocation lookup index nested by `GslbPoolId` -> `endpoint_id`.
    by_pool: FxHashMap<GslbPoolId, FxHashMap<String, GslbEndpointHealth>>,
    /// Timestamp of the latest mesh `GSLB` health snapshot.
    pub mesh_timestamp_ms: u64,
    /// Per-node mesh health summaries indexed by node/endpoint identifier.
    pub mesh_nodes: FxHashMap<String, MeshGslbNodeHealthDto>,
}

impl GslbHealthIndex {
    /// Builds a [`GslbHealthIndex`] from a [`GslbHealthSnapshot`].
    #[must_use]
    pub fn from_snapshot(snapshot: GslbHealthSnapshot) -> Self {
        let mut out = Self::default();
        out.apply_endpoint_snapshot(snapshot);
        out
    }

    /// Replaces endpoint health telemetry while preserving existing mesh node summaries.
    #[must_use]
    pub fn with_endpoint_snapshot(&self, snapshot: GslbHealthSnapshot) -> Self {
        let mut next = Self {
            timestamp_ms: 0,
            by_endpoint: FxHashMap::default(),
            by_pool: FxHashMap::default(),
            mesh_timestamp_ms: self.mesh_timestamp_ms,
            mesh_nodes: self.mesh_nodes.clone(),
        };
        next.apply_endpoint_snapshot(snapshot);
        next
    }

    /// Replaces mesh node health summaries while preserving existing endpoint health telemetry.
    #[must_use]
    pub fn with_mesh_snapshot(&self, snapshot: MeshGslbHealthSnapshotV1) -> Self {
        let mut mesh_nodes =
            FxHashMap::with_capacity_and_hasher(snapshot.nodes.len(), FxBuildHasher);
        for node in snapshot.nodes {
            mesh_nodes.insert(node.node_id.as_str().to_owned(), node);
        }
        Self {
            timestamp_ms: self.timestamp_ms,
            by_endpoint: self.by_endpoint.clone(),
            by_pool: self.by_pool.clone(),
            mesh_timestamp_ms: snapshot.timestamp_ms,
            mesh_nodes,
        }
    }

    fn apply_endpoint_snapshot(&mut self, snapshot: GslbHealthSnapshot) {
        self.timestamp_ms = snapshot.timestamp_ms;
        self.by_endpoint =
            FxHashMap::with_capacity_and_hasher(snapshot.endpoints.len(), FxBuildHasher);
        self.by_pool = FxHashMap::default();
        for ep in snapshot.endpoints {
            self.by_pool
                .entry(ep.pool_id.clone())
                .or_default()
                .insert(ep.endpoint_id.clone(), ep.clone());
            self.by_endpoint
                .insert((ep.pool_id.clone(), ep.endpoint_id.clone()), ep);
        }
    }

    /// Returns health telemetry for `(pool_id, endpoint_id)`, if present in the snapshot (`0` allocations).
    #[must_use]
    #[inline]
    pub fn get(&self, pool_id: &GslbPoolId, endpoint_id: &str) -> Option<&GslbEndpointHealth> {
        self.by_pool
            .get(pool_id)
            .and_then(|pool_map| pool_map.get(endpoint_id))
    }

    /// Returns condensed mesh egress health for `endpoint_id`, if reported.
    #[must_use]
    #[inline]
    pub fn get_mesh_node(&self, endpoint_id: &str) -> Option<&MeshGslbNodeHealthDto> {
        self.mesh_nodes.get(endpoint_id)
    }
}

/// Mutable backing store serialized under a writer mutex to produce atomic [`ZoneSnapshot`]s.
#[derive(Debug, Clone, Default)]
pub(crate) struct ClusterState {
    pub(crate) revision: Revision,
    pub(crate) zones: HashMap<DnsZoneId, DnsZoneConfig>,
    pub(crate) records: HashMap<DnsRecordId, DnsRecordConfig>,
    pub(crate) gslb_pools: HashMap<GslbPoolId, GslbPoolConfig>,
    pub(crate) dnssec_keys: HashMap<String, EdgeDnssecKeyMaterial>,
    pub(crate) geo_overrides: HashMap<String, GeoOverrideRule>,
}

impl ClusterState {
    pub(crate) fn from_cluster_snapshot(snapshot: DnsClusterSnapshot) -> Self {
        let mut state = Self {
            revision: snapshot.revision,
            zones: HashMap::with_capacity(snapshot.zones.len()),
            records: HashMap::with_capacity(snapshot.records.len()),
            gslb_pools: HashMap::with_capacity(snapshot.gslb_pools.len()),
            dnssec_keys: HashMap::with_capacity(snapshot.dnssec_keys.len()),
            geo_overrides: HashMap::with_capacity(snapshot.geo_overrides.len()),
        };
        for z in snapshot.zones {
            state.zones.insert(z.id.clone(), z);
        }
        for r in snapshot.records {
            state.records.insert(r.id.clone(), r);
        }
        for p in snapshot.gslb_pools {
            state.gslb_pools.insert(p.id.clone(), p);
        }
        for k in snapshot.dnssec_keys {
            state.dnssec_keys.insert(k.key_id.clone(), k);
        }
        for g in snapshot.geo_overrides {
            state.geo_overrides.insert(g.id.clone(), g);
        }
        state
    }

    /// Applies an incremental [`DnsConfigDeltaOp`]. Returns `true` if `geo_overrides` changed.
    pub(crate) fn apply_op(&mut self, op: DnsConfigDeltaOp) -> bool {
        match op {
            DnsConfigDeltaOp::UpsertZone(zone) => {
                self.zones.insert(zone.id.clone(), *zone);
                false
            }
            DnsConfigDeltaOp::DeleteZone(zone_id) => {
                self.zones.remove(&zone_id);
                self.records.retain(|_, r| r.zone_id != zone_id);
                self.dnssec_keys.retain(|_, k| k.zone_id != zone_id);
                false
            }
            DnsConfigDeltaOp::UpsertRecord(record) => {
                self.records.insert(record.id.clone(), *record);
                false
            }
            DnsConfigDeltaOp::DeleteRecord(record_id) => {
                self.records.remove(&record_id);
                false
            }
            DnsConfigDeltaOp::UpsertGslbPool(pool) => {
                self.gslb_pools.insert(pool.id.clone(), *pool);
                false
            }
            DnsConfigDeltaOp::DeleteGslbPool(pool_id) => {
                self.gslb_pools.remove(&pool_id);
                false
            }
            DnsConfigDeltaOp::UpsertDnssecKey(key) => {
                self.dnssec_keys.insert(key.key_id.clone(), *key);
                false
            }
            DnsConfigDeltaOp::DeleteDnssecKey(key_id) => {
                self.dnssec_keys.remove(&key_id);
                false
            }
            DnsConfigDeltaOp::DeleteDnssecKeysForZone(zone_id) => {
                self.dnssec_keys.retain(|_, k| k.zone_id != zone_id);
                false
            }
            DnsConfigDeltaOp::UpsertGeoOverride(rule) => {
                self.geo_overrides.insert(rule.id.clone(), rule);
                true
            }
            DnsConfigDeltaOp::DeleteGeoOverride(id) => {
                self.geo_overrides.remove(&id);
                true
            }
        }
    }

    pub(crate) fn apply_events(&mut self, events: &[DnsRevisionEvent]) -> Result<bool, GslbError> {
        let mut geo_changed = false;
        for ev in events {
            if ev.revision.as_u64() <= self.revision.as_u64() && self.revision.as_u64() > 0 {
                return Err(GslbError::RevisionRegression {
                    current: self.revision.as_u64(),
                    event: ev.revision.as_u64(),
                });
            }
            if self.apply_op(ev.op.clone()) {
                geo_changed = true;
            }
            self.revision = ev.revision;
        }
        Ok(geo_changed)
    }

    pub(crate) fn build_geo_entries(&self) -> Vec<GeoOverrideEntry> {
        let mut entries: Vec<GeoOverrideEntry> = self
            .geo_overrides
            .values()
            .map(geo_override_entry_from_rule)
            .collect();
        entries.sort_by(|a, b| a.id.cmp(&b.id));
        entries
    }

    pub(crate) fn compile_snapshot(&self) -> Result<ZoneSnapshot, GslbError> {
        let mut zones = FxHashMap::default();
        let mut zones_by_origin = FxHashMap::default();
        let mut zones_by_origin_wire = FxHashMap::default();
        let now_unix = u32::try_from(current_unix_secs()).unwrap_or(u32::MAX);

        let mut records_by_zone: HashMap<&DnsZoneId, Vec<&DnsRecordConfig>> = HashMap::new();
        for rec in self.records.values() {
            if rec.enabled {
                records_by_zone.entry(&rec.zone_id).or_default().push(rec);
            }
        }

        let mut keys_by_zone: HashMap<&DnsZoneId, Vec<&EdgeDnssecKeyMaterial>> = HashMap::new();
        for key in self.dnssec_keys.values() {
            keys_by_zone.entry(&key.zone_id).or_default().push(key);
        }

        for zone_cfg in self.zones.values() {
            if !zone_cfg.enabled {
                continue;
            }
            let zone_records = records_by_zone
                .get(&zone_cfg.id)
                .map_or(&[][..], Vec::as_slice);
            let zone_keys = keys_by_zone
                .get(&zone_cfg.id)
                .map_or(&[][..], Vec::as_slice);
            let entry = compile_zone_entry(zone_cfg, zone_records, zone_keys, now_unix)?;
            if zones_by_origin.contains_key(&entry.origin) {
                return Err(GslbError::InvalidZone {
                    origin: zone_cfg.origin.clone(),
                    reason: "duplicate enabled zone origin".to_owned(),
                });
            }
            zones_by_origin_wire.insert(
                entry.origin.as_wire().to_vec().into_boxed_slice(),
                zone_cfg.id.clone(),
            );
            zones_by_origin.insert(entry.origin.clone(), zone_cfg.id.clone());
            zones.insert(zone_cfg.id.clone(), entry);
        }

        let mut gslb_pools = FxHashMap::default();
        for (id, pool) in &self.gslb_pools {
            gslb_pools.insert(id.clone(), pool.clone());
        }

        Ok(ZoneSnapshot {
            revision: self.revision,
            zones,
            zones_by_origin,
            zones_by_origin_wire,
            gslb_pools,
        })
    }
}

fn compile_zone_entry(
    zone_cfg: &DnsZoneConfig,
    zone_records: &[&DnsRecordConfig],
    zone_keys: &[&EdgeDnssecKeyMaterial],
    now_unix: u32,
) -> Result<ZoneEntry, GslbError> {
    let origin = parse_zone_origin(&zone_cfg.origin)?;
    let primary_ns =
        parse_zone_target(&zone_cfg.primary_ns, &origin).map_err(|e| GslbError::InvalidZone {
            origin: zone_cfg.origin.clone(),
            reason: format!("invalid primary_ns '{}': {e}", zone_cfg.primary_ns),
        })?;
    let admin_mbox =
        parse_zone_target(&zone_cfg.admin_mbox, &origin).map_err(|e| GslbError::InvalidZone {
            origin: zone_cfg.origin.clone(),
            reason: format!("invalid admin_mbox '{}': {e}", zone_cfg.admin_mbox),
        })?;

    let mut ns_targets = Vec::with_capacity(zone_cfg.ns_records.len());
    for ns in &zone_cfg.ns_records {
        let parsed = parse_zone_target(ns, &origin).map_err(|e| GslbError::InvalidZone {
            origin: zone_cfg.origin.clone(),
            reason: format!("invalid NS target '{ns}': {e}"),
        })?;
        if !ns_targets.contains(&parsed) {
            ns_targets.push(parsed);
        }
    }

    let mut owners: FxHashMap<DnsName, OwnerRecordSet> = FxHashMap::default();
    if !zone_records.is_empty() {
        let mut sorted_records = zone_records.to_vec();
        sorted_records.sort_by(|a, b| a.id.cmp(&b.id));

        for rec in sorted_records {
            let owner = normalize_record_owner(&rec.name, &origin).map_err(|reason| {
                GslbError::InvalidRecord {
                    record_id: rec.id.to_string(),
                    zone_id: zone_cfg.id.to_string(),
                    reason,
                }
            })?;

            let payload = compile_record_payload(&rec.data, &origin).map_err(|reason| {
                GslbError::InvalidRecord {
                    record_id: rec.id.to_string(),
                    zone_id: zone_cfg.id.to_string(),
                    reason,
                }
            })?;

            if let StoredRecordPayload::Static(RData::NS(ref target)) = payload
                && owner == origin
                && !ns_targets.contains(target)
            {
                ns_targets.push(target.clone());
            }

            let stored = StoredRecord {
                id: rec.id.clone(),
                owner: owner.clone(),
                ttl: rec.ttl,
                geo_view: rec.geo_view.as_ref().map(|v| v.to_ascii_lowercase()),
                asn_filter: rec.asn_filter.clone(),
                payload,
            };
            owners.entry(owner).or_default().records.push(stored);
        }
    }

    validate_cname_exclusivity(&origin, &owners)?;
    let empty_non_terminals = compute_empty_non_terminals(&origin, &owners);
    let has_wildcards = owners.keys().any(DnsName::is_wildcard);
    let signing_state = if zone_cfg.dnssec_enabled {
        build_zone_signing_state(&origin, zone_keys, now_unix)?
    } else {
        None
    };

    for (owner, owner_set) in &mut owners {
        if *owner != origin {
            owner_set.precompiled_static = precompile_non_apex_owner(owner, &owner_set.records)?;
        }
    }

    let apex_precompiled_static = build_apex_precompiled_map(
        zone_cfg,
        &origin,
        &primary_ns,
        &admin_mbox,
        &ns_targets,
        &owners,
    )?;

    Ok(ZoneEntry {
        config: zone_cfg.clone(),
        origin,
        primary_ns,
        admin_mbox,
        ns_targets,
        owners,
        apex_precompiled_static,
        empty_non_terminals,
        has_wildcards,
        signing_state,
    })
}

fn build_apex_precompiled_map(
    zone_cfg: &DnsZoneConfig,
    origin: &DnsName,
    primary_ns: &DnsName,
    admin_mbox: &DnsName,
    ns_targets: &[DnsName],
    owners: &FxHashMap<DnsName, OwnerRecordSet>,
) -> Result<Option<FxHashMap<RecordType, PrecompiledRrset>>, GslbError> {
    let soa_ttl = zone_cfg.minimum_ttl_secs;
    let ns_ttl = zone_cfg.minimum_ttl_secs.max(300);
    let soa_rdata = RData::SOA {
        mname: primary_ns.clone(),
        rname: admin_mbox.clone(),
        serial: zone_cfg.soa_serial,
        refresh: zone_cfg.refresh_secs,
        retry: zone_cfg.retry_secs,
        expire: zone_cfg.expire_secs,
        minimum: zone_cfg.minimum_ttl_secs,
    };
    let apex_records = owners
        .get(origin)
        .map_or(&[][..], |set| set.records.as_slice());
    precompile_apex_owner(
        origin,
        &soa_rdata,
        soa_ttl,
        ns_targets,
        ns_ttl,
        apex_records,
    )
}

fn precompile_non_apex_owner(
    owner: &DnsName,
    records: &[StoredRecord],
) -> Result<Option<FxHashMap<RecordType, PrecompiledRrset>>, GslbError> {
    if records.is_empty() {
        return Ok(None);
    }
    let eligible = records.iter().all(|r| {
        r.geo_view.is_none()
            && r.asn_filter.is_empty()
            && matches!(
                &r.payload,
                StoredRecordPayload::Static(rdata) if !matches!(rdata, RData::CNAME(_))
            )
    });
    if !eligible {
        return Ok(None);
    }

    let is_wildcard = owner.is_wildcard();
    let mut grouped: FxHashMap<RecordType, Vec<DnsRecord>> = FxHashMap::default();
    for rec in records {
        if let StoredRecordPayload::Static(rdata) = &rec.payload {
            grouped
                .entry(rdata.record_type())
                .or_default()
                .push(DnsRecord::new(owner.clone(), rec.ttl, rdata.clone()));
        }
    }

    build_precompiled_map(owner, is_wildcard, grouped)
}

fn precompile_apex_owner(
    origin: &DnsName,
    soa_rdata: &RData,
    soa_ttl: u32,
    ns_targets: &[DnsName],
    ns_ttl: u32,
    apex_records: &[StoredRecord],
) -> Result<Option<FxHashMap<RecordType, PrecompiledRrset>>, GslbError> {
    let has_conditional_or_dynamic = apex_records.iter().any(|r| {
        r.geo_view.is_some()
            || !r.asn_filter.is_empty()
            || !matches!(r.payload, StoredRecordPayload::Static(_))
    });

    let mut grouped: FxHashMap<RecordType, Vec<DnsRecord>> = FxHashMap::default();
    grouped
        .entry(RecordType::SOA)
        .or_default()
        .push(DnsRecord::new(origin.clone(), soa_ttl, soa_rdata.clone()));
    if !ns_targets.is_empty() {
        let ns_group = grouped.entry(RecordType::NS).or_default();
        for ns in ns_targets {
            ns_group.push(DnsRecord::new(
                origin.clone(),
                ns_ttl,
                RData::NS(ns.clone()),
            ));
        }
    }

    if !has_conditional_or_dynamic {
        for rec in apex_records {
            if let StoredRecordPayload::Static(rdata) = &rec.payload {
                let rtype = rdata.record_type();
                if rtype == RecordType::NS || rtype == RecordType::DS || rtype == RecordType::DNSKEY
                {
                    continue;
                }
                grouped.entry(rtype).or_default().push(DnsRecord::new(
                    origin.clone(),
                    rec.ttl,
                    rdata.clone(),
                ));
            }
        }
    }

    build_precompiled_map(origin, false, grouped)
}

fn build_precompiled_map(
    owner: &DnsName,
    is_wildcard: bool,
    grouped: FxHashMap<RecordType, Vec<DnsRecord>>,
) -> Result<Option<FxHashMap<RecordType, PrecompiledRrset>>, GslbError> {
    let mut map = FxHashMap::default();
    for (rtype, mut rrset) in grouped {
        let min_ttl = rrset.iter().map(|r| r.ttl).min().unwrap_or(0);
        for rr in &mut rrset {
            rr.ttl = min_ttl;
        }
        let Ok(an_count) = u16::try_from(rrset.len()) else {
            continue;
        };
        if let Some(wire) = precompile_static_rrset_wire(owner, is_wildcard, rtype, &rrset)? {
            map.insert(
                rtype,
                PrecompiledRrset {
                    wire: wire.into_boxed_slice(),
                    an_count,
                },
            );
        }
    }
    if map.is_empty() {
        Ok(None)
    } else {
        Ok(Some(map))
    }
}

fn validate_cname_exclusivity(
    origin: &DnsName,
    owners: &FxHashMap<DnsName, OwnerRecordSet>,
) -> Result<(), GslbError> {
    for (owner, owner_set) in owners {
        let has_cname = owner_set
            .records
            .iter()
            .any(|r| matches!(r.payload, StoredRecordPayload::Static(RData::CNAME(_))));
        if !has_cname {
            continue;
        }
        if *owner == *origin {
            return Err(GslbError::CnameCoexistence {
                zone: origin.to_string(),
                owner: owner.to_string(),
            });
        }
        let has_non_cname = owner_set
            .records
            .iter()
            .any(|r| !matches!(r.payload, StoredRecordPayload::Static(RData::CNAME(_))));
        if has_non_cname {
            return Err(GslbError::CnameCoexistence {
                zone: origin.to_string(),
                owner: owner.to_string(),
            });
        }
    }
    Ok(())
}

fn compute_empty_non_terminals(
    origin: &DnsName,
    owners: &FxHashMap<DnsName, OwnerRecordSet>,
) -> FxHashSet<DnsName> {
    let mut empty_non_terminals = FxHashSet::default();
    for owner in owners.keys() {
        let mut cursor = owner.parent();
        while let Some(anc) = cursor {
            if anc == *origin || !anc.is_subdomain_of(origin) {
                break;
            }
            if !owners.contains_key(&anc) {
                empty_non_terminals.insert(anc.clone());
            }
            cursor = anc.parent();
        }
    }
    empty_non_terminals
}

/// Converts a control-plane [`GeoOverrideRule`] into a [`GeoOverrideEntry`].
#[must_use]
pub fn geo_override_entry_from_rule(rule: &GeoOverrideRule) -> GeoOverrideEntry {
    let mut entry =
        GeoOverrideEntry::new(&rule.id, &rule.cidr).with_coords_e7(rule.lat_e7, rule.lon_e7);
    if let Some(country) = &rule.country {
        entry = entry.with_country(country);
    }
    if let Some(region) = &rule.region {
        entry = entry.with_region(region);
    }
    if let Some(asn) = rule.asn {
        entry = entry.with_asn(asn);
    }
    if let Some(isp_tag) = &rule.isp_tag {
        entry = entry.with_isp_tag(isp_tag);
    }
    entry
}

fn parse_zone_origin(raw: &str) -> Result<DnsName, GslbError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(GslbError::InvalidZone {
            origin: raw.to_owned(),
            reason: "zone origin must not be empty".to_owned(),
        });
    }
    Ok(DnsName::from_str(trimmed)?.to_canonical())
}

pub(crate) fn parse_zone_target(raw: &str, origin: &DnsName) -> Result<DnsName, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("target domain name must not be empty".to_owned());
    }
    if trimmed == "." {
        return Ok(DnsName::root());
    }
    if trimmed == "@" {
        return Ok(origin.clone());
    }
    if trimmed.ends_with('.') || trimmed.contains('.') {
        let parsed = DnsName::from_str(trimmed).map_err(|e| e.to_string())?;
        return Ok(parsed.to_canonical());
    }
    if origin.is_root() {
        let parsed = DnsName::from_str(trimmed).map_err(|e| e.to_string())?;
        return Ok(parsed.to_canonical());
    }
    let combined = format!("{trimmed}.{}", origin.to_zone_origin_string());
    let parsed = DnsName::from_str(&combined).map_err(|e| e.to_string())?;
    Ok(parsed.to_canonical())
}

fn normalize_record_owner(raw_name: &str, origin: &DnsName) -> Result<DnsName, String> {
    let trimmed = raw_name.trim();
    if trimmed.is_empty() || trimmed == "@" {
        return Ok(origin.clone());
    }
    if trimmed == "." {
        if origin.is_root() {
            return Ok(DnsName::root());
        }
        return Err(format!("owner '.' is outside zone '{origin}'"));
    }

    if trimmed.ends_with('.') {
        let parsed = DnsName::from_str(trimmed)
            .map_err(|e| e.to_string())?
            .to_canonical();
        if !parsed.is_subdomain_of(origin) {
            return Err(format!("owner '{parsed}' is outside zone '{origin}'"));
        }
        return Ok(parsed);
    }

    let parsed = DnsName::from_str(trimmed)
        .map_err(|e| e.to_string())?
        .to_canonical();
    if parsed.is_subdomain_of(origin) {
        return Ok(parsed);
    }

    let origin_str = origin.to_zone_origin_string();
    let fqdn_str = if origin.is_root() {
        trimmed.to_owned()
    } else {
        format!("{trimmed}.{origin_str}")
    };
    let combined = DnsName::from_str(&fqdn_str)
        .map_err(|e| e.to_string())?
        .to_canonical();
    if !combined.is_subdomain_of(origin) {
        return Err(format!("owner '{combined}' is outside zone '{origin}'"));
    }
    Ok(combined)
}

fn compile_record_payload(
    data: &DnsRecordData,
    origin: &DnsName,
) -> Result<StoredRecordPayload, String> {
    match data {
        DnsRecordData::A(ip) => Ok(StoredRecordPayload::Static(RData::A(*ip))),
        DnsRecordData::AAAA(ip) => Ok(StoredRecordPayload::Static(RData::AAAA(*ip))),
        DnsRecordData::CNAME(target) => {
            let name = parse_zone_target(target, origin)?;
            Ok(StoredRecordPayload::Static(RData::CNAME(name)))
        }
        DnsRecordData::TXT(strings) => {
            let joined = strings.join("");
            Ok(StoredRecordPayload::Static(RData::txt_from_str(&joined)))
        }
        DnsRecordData::NS(target) => {
            let name = parse_zone_target(target, origin)?;
            Ok(StoredRecordPayload::Static(RData::NS(name)))
        }
        DnsRecordData::MX {
            preference,
            exchange,
        } => {
            let name = parse_zone_target(exchange, origin)?;
            Ok(StoredRecordPayload::Static(RData::MX {
                preference: *preference,
                exchange: name,
            }))
        }
        DnsRecordData::SRV {
            priority,
            weight,
            port,
            target,
        } => {
            let name = parse_zone_target(target, origin)?;
            Ok(StoredRecordPayload::Static(RData::SRV {
                priority: *priority,
                weight: *weight,
                port: *port,
                target: name,
            }))
        }
        DnsRecordData::CAA { flags, tag, value } => Ok(StoredRecordPayload::Static(
            RData::caa_str(*flags, tag.clone(), value),
        )),
        DnsRecordData::HTTPS {
            priority,
            target,
            alpn,
            port,
            ipv4_hints,
            ipv6_hints,
        } => {
            let target_name = if target.trim() == "." || target.trim().is_empty() {
                DnsName::root()
            } else {
                parse_zone_target(target, origin)?
            };
            let params = build_svcb_params(alpn, *port, ipv4_hints, ipv6_hints);
            Ok(StoredRecordPayload::Static(RData::HTTPS(SvcbData {
                priority: *priority,
                target_name,
                params,
            })))
        }
        DnsRecordData::Alias {
            target_name,
            gslb_pool_id,
        } => {
            if target_name.is_none() && gslb_pool_id.is_none() {
                return Err("ALIAS record requires target_name or gslb_pool_id".to_owned());
            }
            let parsed_target = match target_name {
                Some(t) => Some(parse_zone_target(t, origin)?),
                None => None,
            };
            Ok(StoredRecordPayload::Alias {
                target_name: parsed_target,
                gslb_pool_id: gslb_pool_id.clone(),
            })
        }
        DnsRecordData::GslbPool {
            pool_id,
            synthesize_https,
            https_alpn,
            https_port,
        } => Ok(StoredRecordPayload::GslbPool {
            pool_id: pool_id.clone(),
            synthesize_https: *synthesize_https,
            https_alpn: https_alpn.clone(),
            https_port: *https_port,
        }),
    }
}

pub(crate) fn build_svcb_params(
    alpn: &[String],
    port: Option<u16>,
    ipv4_hints: &[Ipv4Addr],
    ipv6_hints: &[Ipv6Addr],
) -> Vec<SvcbParam> {
    let mut params = Vec::new();
    if !alpn.is_empty() {
        params.push(SvcbParam::Alpn(alpn.to_vec()));
    }
    if let Some(p) = port {
        params.push(SvcbParam::Port(p));
    }
    if !ipv4_hints.is_empty() {
        params.push(SvcbParam::Ipv4Hint(ipv4_hints.to_vec()));
    }
    if !ipv6_hints.is_empty() {
        params.push(SvcbParam::Ipv6Hint(ipv6_hints.to_vec()));
    }
    params
}

fn build_zone_signing_state(
    origin: &DnsName,
    keys: &[&EdgeDnssecKeyMaterial],
    now_unix: u32,
) -> Result<Option<Arc<ZoneSigningState>>, GslbError> {
    let mut sorted_keys = keys.to_vec();
    sorted_keys.sort_by(|a, b| a.key_id.cmp(&b.key_id));

    let ksk_candidate = sorted_keys
        .iter()
        .copied()
        .find(|k| k.is_ksk && k.active && k.algorithm == DNSSEC_ALG_ECDSAP256SHA256);
    let zsk_candidate = sorted_keys
        .iter()
        .copied()
        .find(|k| !k.is_ksk && k.active && k.algorithm == DNSSEC_ALG_ECDSAP256SHA256);

    let (Some(ksk_mat), Some(zsk_mat)) = (ksk_candidate, zsk_candidate) else {
        // Keys might not yet be delivered during staged zone+key delta sequences.
        return Ok(None);
    };

    let ksk_pair = DnssecKeyPair::from_pkcs8_der(ksk_mat.private_key_pkcs8_der.expose_secret())
        .map_err(|e| GslbError::InvalidDnssecKey {
            key_id: ksk_mat.key_id.clone(),
            reason: e.to_string(),
        })?;
    let zsk_pair = DnssecKeyPair::from_pkcs8_der(zsk_mat.private_key_pkcs8_der.expose_secret())
        .map_err(|e| GslbError::InvalidDnssecKey {
            key_id: zsk_mat.key_id.clone(),
            reason: e.to_string(),
        })?;

    let mut additional_dnskeys = Vec::new();
    for mat in sorted_keys {
        if mat.key_id == ksk_mat.key_id || mat.key_id == zsk_mat.key_id {
            continue;
        }
        if mat.algorithm != DNSSEC_ALG_ECDSAP256SHA256 {
            continue;
        }
        let dnskey =
            DnsKeyData::decode(&mat.dnskey_rdata).map_err(|e| GslbError::InvalidDnssecKey {
                key_id: mat.key_id.clone(),
                reason: e.to_string(),
            })?;
        additional_dnskeys.push(dnskey);
    }

    let state = ZoneSigningState::from_keypairs_with_standby(
        origin,
        ksk_pair,
        zsk_pair,
        additional_dnskeys,
        DEFAULT_DNSKEY_TTL,
        now_unix,
    )?;
    Ok(Some(Arc::new(state)))
}
