//! Authoritative `DNS` engine (`ArcSwap` hot-reloaded state + 8-step `GSLB` & `DNSSEC` pipeline).

use std::collections::HashSet;
use std::net::IpAddr;
use std::sync::Arc;
use std::sync::atomic::Ordering;

use arc_swap::{ArcSwap, Guard};
use nozdormu_dns_dnssec::{ShardedRrsigCache, build_nodata_nsec, build_nxdomain_nsec};
use nozdormu_dns_geo::{GeoEngine, GeoLookupRef, GeoState, OverrideRadixTrie};
use nozdormu_dns_wire::{
    ClientSubnet, DnsCookie, DnsMessage, DnsName, DnsQuestion, DnsRecord, Edns0Opt, EdnsOption,
    FastQuery, Opcode, RCode, RData, RecordClass, RecordType, encode_message_into,
    encode_precompiled_fast_response, encode_simple_fast_response,
};
use nozdormu_proto::{
    Dns01ChallengeLease, DnsClusterSnapshot, DnsConfigDeltaOp, DnsRecordConfig, DnsRevisionEvent,
    DnsZoneConfig, DnsZoneId, EdgeDnssecKeyMaterial, GeoOverrideRule, GslbHealthSnapshot,
    GslbPoolConfig, Revision,
};
use parking_lot::Mutex;
use tokio::sync::watch;

use crate::challenge::{ChallengeOverlay, current_unix_secs};
use crate::cluster_dns::ClusterDnsSnapshot;
use crate::error::GslbError;
use crate::metrics::EngineMetrics;
use crate::prober::{ActiveVipProber, ActiveVipProberConfig, ProberHealthMap};
use crate::scheduler::{
    GslbQueryKind, ScheduleOutcome, compute_ecs_scope_prefix_len, query_kind_from_rtype,
    schedule_gslb_pool_ref,
};
use crate::snapshot::{
    ClusterState, GslbHealthIndex, PrecompiledRrset, StoredRecord, StoredRecordPayload, ZoneEntry,
    ZoneSnapshot, geo_override_entry_from_rule,
};

/// Maximum recursion hops for `CNAME` chasing and `ALIAS` target flattening.
pub const MAX_ALIAS_HOPS: usize = 8;

/// Default `EDNS0` `UDP` payload size advertised in server responses.
const SERVER_EDNS_UDP_SIZE: u16 = 1232;

/// Per-query execution context passed to [`AuthoritativeEngine::resolve`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QueryContext {
    /// Transport source IP address of the DNS client/resolver.
    pub client_ip: IpAddr,
    /// Query evaluation timestamp in Unix seconds (used for `DNSSEC` windows and `ACME` `TTL`s).
    pub now_unix: u32,
}

impl QueryContext {
    /// Creates a [`QueryContext`] using the current system Unix timestamp.
    #[must_use]
    pub fn new(client_ip: IpAddr) -> Self {
        let now_unix = u32::try_from(current_unix_secs()).unwrap_or(u32::MAX);
        Self {
            client_ip,
            now_unix,
        }
    }

    /// Creates a [`QueryContext`] with an explicit deterministic Unix timestamp.
    #[must_use]
    pub const fn with_time(client_ip: IpAddr, now_unix: u32) -> Self {
        Self {
            client_ip,
            now_unix,
        }
    }
}

/// Lock-free authoritative `DNS` zone engine and multi-tier `GSLB` scheduler.
#[derive(Debug)]
pub struct AuthoritativeEngine {
    zone_snapshot: Arc<ArcSwap<ZoneSnapshot>>,
    cluster_dns: ArcSwap<Option<Arc<ClusterDnsSnapshot>>>,
    health_snapshot: ArcSwap<GslbHealthIndex>,
    geo: Arc<GeoEngine>,
    rrsig_cache: Arc<ShardedRrsigCache>,
    challenges: ChallengeOverlay,
    prober_health: Arc<ProberHealthMap>,
    metrics: EngineMetrics,
    writer_state: Mutex<ClusterState>,
}

impl AuthoritativeEngine {
    /// Creates an empty [`AuthoritativeEngine`] backed by `geo` and a fresh [`ShardedRrsigCache`].
    #[must_use]
    pub fn new(geo: Arc<GeoEngine>) -> Self {
        Self::with_rrsig_cache(geo, Arc::new(ShardedRrsigCache::new()))
    }

    /// Creates an empty [`AuthoritativeEngine`] with an explicit [`ShardedRrsigCache`].
    #[must_use]
    pub fn with_rrsig_cache(geo: Arc<GeoEngine>, rrsig_cache: Arc<ShardedRrsigCache>) -> Self {
        Self {
            zone_snapshot: Arc::new(ArcSwap::from_pointee(ZoneSnapshot::default())),
            cluster_dns: ArcSwap::from_pointee(None),
            health_snapshot: ArcSwap::from_pointee(GslbHealthIndex::default()),
            geo,
            rrsig_cache,
            challenges: ChallengeOverlay::new(),
            prober_health: Arc::new(ProberHealthMap::new()),
            metrics: EngineMetrics::new(),
            writer_state: Mutex::new(ClusterState::default()),
        }
    }

    /// Builds an [`AuthoritativeEngine`] initialized from a full [`DnsClusterSnapshot`].
    ///
    /// # Errors
    ///
    /// Returns [`GslbError`] if zone/record/key validation or geo-override compilation fails.
    pub fn from_snapshot(
        geo: Arc<GeoEngine>,
        snapshot: DnsClusterSnapshot,
    ) -> Result<Self, GslbError> {
        let engine = Self::new(geo);
        engine.apply_cluster_snapshot(snapshot)?;
        Ok(engine)
    }

    /// Atomically replaces the active zone, record, `GSLB` pool, `DNSSEC` key, and geo-override
    /// state from a full [`DnsClusterSnapshot`].
    ///
    /// # Errors
    ///
    /// Returns [`GslbError`] without altering active state if validation fails.
    pub fn apply_cluster_snapshot(&self, snapshot: DnsClusterSnapshot) -> Result<(), GslbError> {
        self.apply_cluster_snapshot_with_commit(snapshot, || Ok(()))
    }

    /// Validates the snapshot, runs `commit`, then publishes the compiled state without
    /// repeating fallible validation. The callback must not re-enter engine writers.
    ///
    /// # Errors
    ///
    /// Validation or commit failure leaves the active state untouched.
    pub fn apply_cluster_snapshot_with_commit<E: From<GslbError>>(
        &self,
        snapshot: DnsClusterSnapshot,
        commit: impl FnOnce() -> Result<(), E>,
    ) -> Result<(), E> {
        let health = snapshot.health.clone();
        let next_state = ClusterState::from_cluster_snapshot(snapshot);
        let geo_entries = next_state.build_geo_entries();
        let compiled = next_state.compile_snapshot()?;
        let next_trie = OverrideRadixTrie::from_entries(&geo_entries).map_err(GslbError::from)?;

        {
            let mut guard = self.writer_state.lock();
            commit()?;
            *guard = next_state;
            self.geo.reload_overrides(next_trie);
            self.zone_snapshot.store(Arc::new(compiled));
        }
        if let Some(health_snap) = health {
            self.apply_health_snapshot(health_snap);
        }
        self.prober_health.prune_stale(&self.zone_snapshot.load());
        Ok(())
    }

    /// Applies an ordered batch of [`DnsRevisionEvent`] incremental mutations transactionally.
    ///
    /// # Errors
    ///
    /// Returns [`GslbError`] if revision ordering regresses or the resulting snapshot is invalid,
    /// leaving the previously active [`ZoneSnapshot`] untouched.
    pub fn apply_delta_events(&self, events: &[DnsRevisionEvent]) -> Result<(), GslbError> {
        self.apply_delta_events_with_commit(events, || Ok(()))
    }

    /// For a non-empty batch, runs `commit` under the writer lock after validation and
    /// before publishing any changes. The callback must not re-enter engine writers.
    ///
    /// # Errors
    ///
    /// Validation or commit failure leaves the active state untouched.
    pub fn apply_delta_events_with_commit<E: From<GslbError>>(
        &self,
        events: &[DnsRevisionEvent],
        commit: impl FnOnce() -> Result<(), E>,
    ) -> Result<(), E> {
        if events.is_empty() {
            return Ok(());
        }
        let mut guard = self.writer_state.lock();
        let mut candidate = guard.clone();
        let geo_changed = candidate.apply_events(events)?;
        let compiled = candidate.compile_snapshot()?;
        let next_trie = if geo_changed {
            Some(
                OverrideRadixTrie::from_entries(&candidate.build_geo_entries())
                    .map_err(GslbError::from)?,
            )
        } else {
            None
        };

        commit()?;
        *guard = candidate;
        if let Some(trie) = next_trie {
            self.geo.reload_overrides(trie);
        }
        self.zone_snapshot.store(Arc::new(compiled));
        drop(guard);
        self.prober_health.prune_stale(&self.zone_snapshot.load());
        Ok(())
    }

    /// Applies a single [`DnsConfigDeltaOp`] mutation (useful for `Standalone` configuration updates).
    ///
    /// # Errors
    ///
    /// Returns [`GslbError`] if the resulting configuration fails validation.
    pub fn apply_delta_op(&self, op: DnsConfigDeltaOp) -> Result<(), GslbError> {
        let mut guard = self.writer_state.lock();
        let mut candidate = guard.clone();
        let geo_changed = candidate.apply_op(op);
        let compiled = candidate.compile_snapshot()?;
        let next_trie = if geo_changed {
            Some(OverrideRadixTrie::from_entries(
                &candidate.build_geo_entries(),
            )?)
        } else {
            None
        };

        *guard = candidate;
        if let Some(trie) = next_trie {
            self.geo.reload_overrides(trie);
        }
        self.zone_snapshot.store(Arc::new(compiled));
        drop(guard);
        self.prober_health.prune_stale(&self.zone_snapshot.load());
        Ok(())
    }

    /// Atomically replaces the active [`ClusterDnsSnapshot`] for Kubernetes internal DNS.
    pub fn set_cluster_dns_snapshot(&self, snapshot: Option<Arc<ClusterDnsSnapshot>>) {
        self.cluster_dns.store(Arc::new(snapshot));
    }

    /// Loads a lock-free guard to the current [`ClusterDnsSnapshot`].
    #[must_use]
    pub fn load_cluster_dns_snapshot(&self) -> Guard<Arc<Option<Arc<ClusterDnsSnapshot>>>> {
        self.cluster_dns.load()
    }

    /// Atomically replaces the active [`GslbHealthIndex`] endpoint telemetry from a control-plane
    /// [`GslbHealthSnapshot`] while preserving the latest mesh health summaries.
    pub fn apply_health_snapshot(&self, health: GslbHealthSnapshot) {
        let current = self.health_snapshot.load();
        self.health_snapshot
            .store(Arc::new(current.with_endpoint_snapshot(health)));
    }

    /// Atomically updates condensed mesh `GSLB` health summaries while preserving existing
    /// endpoint telemetry.
    pub fn apply_mesh_gslb_health(&self, snapshot: nozdormu_proto::MeshGslbHealthSnapshotV1) {
        let current = self.health_snapshot.load();
        self.health_snapshot
            .store(Arc::new(current.with_mesh_snapshot(snapshot)));
    }

    /// Inserts or replaces an authoritative zone (`Standalone` helper).
    ///
    /// # Errors
    ///
    /// Returns [`GslbError`] if the zone configuration is invalid.
    pub fn upsert_zone(&self, zone: DnsZoneConfig) -> Result<(), GslbError> {
        self.apply_delta_op(DnsConfigDeltaOp::UpsertZone(Box::new(zone)))
    }

    /// Inserts or replaces an authoritative DNS record (`Standalone` helper).
    ///
    /// # Errors
    ///
    /// Returns [`GslbError`] if the record configuration or `CNAME` coexistence is invalid.
    pub fn upsert_record(&self, record: DnsRecordConfig) -> Result<(), GslbError> {
        self.apply_delta_op(DnsConfigDeltaOp::UpsertRecord(Box::new(record)))
    }

    /// Inserts or replaces a `GSLB` pool (`Standalone` helper).
    ///
    /// # Errors
    ///
    /// Returns [`GslbError`] if recompiling the snapshot fails.
    pub fn upsert_gslb_pool(&self, pool: GslbPoolConfig) -> Result<(), GslbError> {
        self.apply_delta_op(DnsConfigDeltaOp::UpsertGslbPool(Box::new(pool)))
    }

    /// Inserts or replaces a `DNSSEC` signing key (`Standalone` helper).
    ///
    /// # Errors
    ///
    /// Returns [`GslbError`] if the key material is malformed.
    pub fn upsert_dnssec_key(&self, key: EdgeDnssecKeyMaterial) -> Result<(), GslbError> {
        self.apply_delta_op(DnsConfigDeltaOp::UpsertDnssecKey(Box::new(key)))
    }

    /// Replaces all custom `CIDR`/`ASN` geo-override rules and atomically updates [`GeoEngine`].
    ///
    /// # Errors
    ///
    /// Returns [`GslbError`] if any `CIDR` prefix is invalid.
    pub fn reload_geo_overrides(&self, rules: &[GeoOverrideRule]) -> Result<(), GslbError> {
        let mut guard = self.writer_state.lock();
        let mut candidate = guard.clone();
        candidate.geo_overrides.clear();
        for rule in rules {
            candidate
                .geo_overrides
                .insert(rule.id.clone(), rule.clone());
        }
        let entries: Vec<_> = rules.iter().map(geo_override_entry_from_rule).collect();
        let trie = OverrideRadixTrie::from_entries(&entries)?;
        *guard = candidate;
        self.geo.reload_overrides(trie);
        Ok(())
    }

    /// Inserts or refreshes an ephemeral `ACME` `DNS-01` `_acme-challenge` `TXT` lease.
    ///
    /// # Errors
    ///
    /// Returns [`GslbError::Wire`] if `lease.fqdn` is invalid.
    pub fn upsert_acme_challenge(&self, lease: Dns01ChallengeLease) -> Result<(), GslbError> {
        self.challenges.upsert(lease)
    }

    /// Inserts or refreshes an ephemeral `ACME` `DNS-01` lease anchored at `now_unix`.
    ///
    /// # Errors
    ///
    /// Returns [`GslbError::Wire`] if `lease.fqdn` is invalid.
    pub fn upsert_acme_challenge_at(
        &self,
        lease: Dns01ChallengeLease,
        now_unix: u64,
    ) -> Result<(), GslbError> {
        self.challenges.upsert_at(lease, now_unix)
    }

    /// Withdraws an active `ACME` `DNS-01` challenge lease by `challenge_id`.
    pub fn remove_acme_challenge(&self, challenge_id: &str) -> bool {
        self.challenges.remove(challenge_id)
    }

    /// Purges expired `ACME` `DNS-01` challenge leases at `now_unix` and returns the count purged.
    pub fn cleanup_expired_challenges_at(&self, now_unix: u64) -> usize {
        self.challenges.cleanup_expired_at(now_unix)
    }

    /// Creates an [`ActiveVipProber`] bound to this engine's `ZoneSnapshot` and `ProberHealthMap`.
    #[must_use]
    pub fn create_vip_prober(&self, config: ActiveVipProberConfig) -> ActiveVipProber {
        ActiveVipProber::new(
            Arc::clone(&self.zone_snapshot),
            Arc::clone(&self.prober_health),
            config,
        )
    }

    /// Spawns a background [`ActiveVipProber`] task on the active Tokio runtime until `shutdown`.
    #[must_use]
    pub fn spawn_vip_prober(
        &self,
        config: ActiveVipProberConfig,
        shutdown: watch::Receiver<bool>,
    ) -> tokio::task::JoinHandle<()> {
        let prober = self.create_vip_prober(config);
        tokio::spawn(async move {
            prober.run(shutdown).await;
        })
    }

    /// Returns the currently applied control-plane DNS [`Revision`].
    #[must_use]
    pub fn revision(&self) -> Revision {
        self.zone_snapshot.load().revision
    }

    /// Returns the count of enabled authoritative zones currently loaded.
    #[must_use]
    pub fn zones_count(&self) -> usize {
        self.zone_snapshot.load().zones.len()
    }

    /// Loads a lock-free guard to the current [`ZoneSnapshot`] without atomic refcount traffic.
    #[must_use]
    pub fn load_zone_snapshot(&self) -> Guard<Arc<ZoneSnapshot>> {
        self.zone_snapshot.load()
    }

    /// Returns `true` if at least one ephemeral `ACME` `DNS-01` challenge entry may be active.
    #[must_use]
    #[inline]
    pub fn may_have_acme_challenges(&self) -> bool {
        self.challenges.may_have_entries()
    }

    /// Loads the current atomic [`ZoneSnapshot`].
    #[must_use]
    pub fn snapshot(&self) -> Arc<ZoneSnapshot> {
        self.zone_snapshot.load_full()
    }

    /// Loads the current atomic [`GslbHealthIndex`].
    #[must_use]
    pub fn health_snapshot(&self) -> Arc<GslbHealthIndex> {
        self.health_snapshot.load_full()
    }

    /// Returns a reference to the shared [`GeoEngine`].
    #[must_use]
    pub const fn geo(&self) -> &Arc<GeoEngine> {
        &self.geo
    }

    /// Returns a reference to the shared [`ShardedRrsigCache`].
    #[must_use]
    pub const fn rrsig_cache(&self) -> &Arc<ShardedRrsigCache> {
        &self.rrsig_cache
    }

    /// Returns a reference to the shared [`ProberHealthMap`].
    #[must_use]
    pub const fn prober_health(&self) -> &Arc<ProberHealthMap> {
        &self.prober_health
    }

    /// Returns a reference to the atomic [`EngineMetrics`].
    #[must_use]
    pub const fn metrics(&self) -> &EngineMetrics {
        &self.metrics
    }

    /// Executes the 8-step authoritative `DNS` + `GSLB` + online `DNSSEC` resolution pipeline.
    #[must_use]
    pub fn resolve(&self, query: &DnsMessage, ctx: QueryContext) -> DnsMessage {
        let snapshot = self.zone_snapshot.load();
        self.resolve_with_snapshot(query, ctx, &snapshot, None, None)
    }

    /// Zero-allocation `UDP` fast-path resolver writing wire bytes directly into `out`.
    ///
    /// - Serves pure-static `DO=0` queries directly from `0xC00C` precompiled wire blocks with
    ///   `0` heap allocations and `0` `GeoIP` work.
    /// - Seamlessly delegates `GSLB`, `ALIAS`, `CNAME`, `DO=1` `DNSSEC`, `ACME` challenges,
    ///   negative proofs, and oversized `RFC 2181` truncations to the full resolution pipeline
    ///   using reusable `scratch_vec`.
    #[allow(clippy::too_many_arguments)]
    pub fn resolve_fast_udp_into(
        &self,
        snapshot: &ZoneSnapshot,
        matched_zone: Option<&ZoneEntry>,
        fast: &FastQuery<'_>,
        ctx: QueryContext,
        reply_cookie: Option<DnsCookie>,
        max_bytes: usize,
        out: &mut [u8],
        scratch_vec: &mut Vec<u8>,
        batch_queries: Option<&mut u64>,
    ) -> Option<usize> {
        if let Some(counter) = batch_queries {
            *counter += 1;
        } else {
            self.metrics.queries_total.fetch_add(1, Ordering::Relaxed);
        }

        if let Some(edns) = fast.edns
            && edns.version > 0
        {
            return encode_simple_fast_response(
                fast,
                RCode::BadVers,
                false,
                SERVER_EDNS_UDP_SIZE,
                None,
                reply_cookie,
                max_bytes,
                out,
            );
        }

        if fast.qclass != RecordClass::IN && fast.qclass != RecordClass::ANY {
            self.metrics.refused_total.fetch_add(1, Ordering::Relaxed);
            return encode_simple_fast_response(
                fast,
                RCode::Refused,
                false,
                SERVER_EDNS_UDP_SIZE,
                None,
                reply_cookie,
                max_bytes,
                out,
            );
        }

        let ecs_opt = fast
            .edns
            .and_then(|e| e.ecs)
            .filter(|ecs| ecs.source_prefix_len > 0);

        if !self.challenges.may_have_entries() {
            let Some(zone) = matched_zone else {
                self.metrics.refused_total.fetch_add(1, Ordering::Relaxed);
                let reply_ecs = ecs_opt
                    .and_then(|ecs| ClientSubnet::new(ecs.address, ecs.source_prefix_len, 0).ok());
                return encode_simple_fast_response(
                    fast,
                    RCode::Refused,
                    false,
                    SERVER_EDNS_UDP_SIZE,
                    reply_ecs,
                    reply_cookie,
                    max_bytes,
                    out,
                );
            };

            if !fast.do_bit()
                && fast.qclass == RecordClass::IN
                && let Some(pre) = lookup_precompiled_static(zone, fast)
            {
                let reply_ecs = ecs_opt
                    .and_then(|ecs| ClientSubnet::new(ecs.address, ecs.source_prefix_len, 0).ok());
                if let Some(written) = encode_precompiled_fast_response(
                    fast,
                    &pre.wire,
                    pre.an_count,
                    SERVER_EDNS_UDP_SIZE,
                    reply_ecs,
                    reply_cookie,
                    max_bytes,
                    out,
                ) {
                    return Some(written);
                }
            }
        }

        let mut msg = build_message_from_fast_query(fast);
        let resp =
            self.resolve_with_snapshot_counted(&mut msg, ctx, snapshot, matched_zone, reply_cookie);
        encode_message_into(&resp, max_bytes, scratch_vec).ok()?;
        let len = scratch_vec.len();
        if len > out.len() {
            return None;
        }
        out[..len].copy_from_slice(scratch_vec);
        Some(len)
    }

    fn resolve_with_snapshot(
        &self,
        query: &DnsMessage,
        ctx: QueryContext,
        snapshot: &ZoneSnapshot,
        prematched_zone: Option<&ZoneEntry>,
        reply_cookie: Option<DnsCookie>,
    ) -> DnsMessage {
        self.metrics.queries_total.fetch_add(1, Ordering::Relaxed);
        if let Some(early) = self.validate_query_header(query, reply_cookie) {
            return early;
        }
        self.resolve_validated(query, ctx, snapshot, prematched_zone, reply_cookie)
    }

    fn resolve_with_snapshot_counted(
        &self,
        query: &mut DnsMessage,
        ctx: QueryContext,
        snapshot: &ZoneSnapshot,
        prematched_zone: Option<&ZoneEntry>,
        reply_cookie: Option<DnsCookie>,
    ) -> DnsMessage {
        self.resolve_validated(query, ctx, snapshot, prematched_zone, reply_cookie)
    }

    fn resolve_validated(
        &self,
        query: &DnsMessage,
        ctx: QueryContext,
        snapshot: &ZoneSnapshot,
        prematched_zone: Option<&ZoneEntry>,
        reply_cookie: Option<DnsCookie>,
    ) -> DnsMessage {
        let question = &query.questions[0];
        let qname = if question.name.is_canonical() {
            question.name.clone()
        } else {
            question.name.to_canonical()
        };
        let qtype = question.qtype;
        let do_bit = query.do_bit();

        // Step 1: Extract ECS IP (source_prefix_len > 0) or transport client IP.
        let ecs_opt = query
            .client_subnet()
            .filter(|ecs| ecs.source_prefix_len > 0)
            .copied();
        let target_ip = ecs_opt.map_or(ctx.client_ip, |ecs| ecs.address);

        // Step 2: Lazy zero-allocation GeoIP state guard (MMDB/Radix only queried on demand).
        let geo_guard = self.geo.load_state();
        let mut geo = LazyGeo::new(&geo_guard, target_ip);

        let health_index = self.health_snapshot.load();
        let matched_zone =
            prematched_zone.or_else(|| snapshot.find_zone_canonical_wire(qname.as_wire()));

        // Step 3: Ephemeral ACME `_acme-challenge` TXT overlay priority check (zero-lock when empty).
        if self.challenges.may_have_entries()
            && let Some(overlay_resp) = self.try_resolve_acme_overlay(
                query,
                snapshot,
                &health_index,
                matched_zone,
                &qname,
                qtype,
                &mut geo,
                target_ip,
                do_bit,
                ctx.now_unix,
                ecs_opt,
                reply_cookie,
            )
        {
            return overlay_resp;
        }

        // Step 4: Longest-suffix authoritative zone lookup.
        let Some(zone) = matched_zone else {
            self.metrics.refused_total.fetch_add(1, Ordering::Relaxed);
            return self.finalize_simple(
                query,
                RCode::Refused,
                false,
                ecs_opt,
                reply_cookie,
                false,
            );
        };

        // Steps 5, 6, 7: Authoritative matching, Apex ALIAS flattening, and GSLB scheduling.
        self.dispatch_zone_resolution(
            query,
            snapshot,
            &health_index,
            zone,
            &qname,
            qtype,
            &mut geo,
            target_ip,
            do_bit,
            ctx.now_unix,
            ecs_opt,
            reply_cookie,
        )
    }

    fn validate_query_header(
        &self,
        query: &DnsMessage,
        reply_cookie: Option<DnsCookie>,
    ) -> Option<DnsMessage> {
        if query.header.opcode != Opcode::Query {
            return Some(self.finalize_simple(
                query,
                RCode::NotImp,
                false,
                None,
                reply_cookie,
                false,
            ));
        }
        if query.questions.len() != 1 {
            return Some(self.finalize_simple(
                query,
                RCode::FormErr,
                false,
                None,
                reply_cookie,
                false,
            ));
        }
        if let Some(edns) = &query.edns
            && edns.version > 0
        {
            return Some(self.finalize_simple(
                query,
                RCode::BadVers,
                false,
                None,
                reply_cookie,
                false,
            ));
        }
        let question = &query.questions[0];
        if question.qclass != RecordClass::IN && question.qclass != RecordClass::ANY {
            self.metrics.refused_total.fetch_add(1, Ordering::Relaxed);
            return Some(self.finalize_simple(
                query,
                RCode::Refused,
                false,
                None,
                reply_cookie,
                false,
            ));
        }
        None
    }

    #[allow(clippy::too_many_arguments)]
    fn try_resolve_acme_overlay(
        &self,
        query: &DnsMessage,
        snapshot: &ZoneSnapshot,
        health_index: &GslbHealthIndex,
        matched_zone: Option<&ZoneEntry>,
        qname: &DnsName,
        qtype: RecordType,
        geo: &mut LazyGeo<'_>,
        target_ip: IpAddr,
        do_bit: bool,
        now_unix: u32,
        ecs_opt: Option<ClientSubnet>,
        reply_cookie: Option<DnsCookie>,
    ) -> Option<DnsMessage> {
        let active_challenges = self.challenges.lookup_active(qname, u64::from(now_unix));
        if active_challenges.is_empty() {
            return None;
        }

        if qtype == RecordType::TXT || qtype == RecordType::ANY {
            self.metrics
                .acme_challenge_hits_total
                .fetch_add(1, Ordering::Relaxed);
            let min_ttl = active_challenges
                .iter()
                .map(|c| u32::try_from(c.ttl_secs).unwrap_or(u32::MAX))
                .min()
                .unwrap_or(60);
            let mut answer_items: Vec<AnswerItem> = active_challenges
                .iter()
                .map(|c| AnswerItem {
                    record: DnsRecord::new(
                        qname.clone(),
                        min_ttl,
                        RData::txt_from_str(&c.txt_value),
                    ),
                    signing_zone_id: matched_zone.map(|z| z.config.id.clone()),
                    signed_owner: qname.clone(),
                    already_signed: false,
                })
                .collect();

            if qtype == RecordType::ANY
                && let Some(zone) = matched_zone
                && let ResolveResolution::Positive { items, .. } = self.resolve_in_zone(
                    snapshot,
                    health_index,
                    zone,
                    qname,
                    qtype,
                    geo,
                    target_ip,
                    do_bit,
                )
            {
                for item in items {
                    if item.record.rtype != RecordType::TXT {
                        answer_items.push(item);
                    }
                }
            }

            return Some(self.build_positive_response(
                query,
                snapshot,
                answer_items,
                do_bit,
                now_unix,
                ecs_opt,
                reply_cookie,
                false,
            ));
        }

        let static_has_match = matched_zone.is_some_and(|zone| {
            matches!(
                self.resolve_in_zone(
                    snapshot,
                    health_index,
                    zone,
                    qname,
                    qtype,
                    geo,
                    target_ip,
                    do_bit,
                ),
                ResolveResolution::Positive { .. } | ResolveResolution::ServFail
            )
        });
        if static_has_match {
            return None;
        }

        self.metrics.nodata_total.fetch_add(1, Ordering::Relaxed);
        let mut existing_types = vec![RecordType::TXT];
        if let Some(zone) = matched_zone {
            for rt in zone.existing_types_at(qname, &snapshot.gslb_pools) {
                if !existing_types.contains(&rt) {
                    existing_types.push(rt);
                }
            }
        }
        existing_types.retain(|&rt| rt != qtype);
        Some(self.build_nodata_response(
            query,
            matched_zone,
            qname,
            &existing_types,
            do_bit,
            now_unix,
            ecs_opt,
            reply_cookie,
            false,
        ))
    }

    #[allow(clippy::too_many_arguments)]
    fn dispatch_zone_resolution(
        &self,
        query: &DnsMessage,
        snapshot: &ZoneSnapshot,
        health_index: &GslbHealthIndex,
        zone: &ZoneEntry,
        qname: &DnsName,
        qtype: RecordType,
        geo: &mut LazyGeo<'_>,
        target_ip: IpAddr,
        do_bit: bool,
        now_unix: u32,
        ecs_opt: Option<ClientSubnet>,
        reply_cookie: Option<DnsCookie>,
    ) -> DnsMessage {
        match self.resolve_in_zone(
            snapshot,
            health_index,
            zone,
            qname,
            qtype,
            geo,
            target_ip,
            do_bit,
        ) {
            ResolveResolution::Positive {
                items,
                geo_decision_used,
            } => self.build_positive_response(
                query,
                snapshot,
                items,
                do_bit,
                now_unix,
                ecs_opt,
                reply_cookie,
                geo_decision_used,
            ),
            ResolveResolution::NoData {
                mut existing_types,
                geo_decision_used,
            } => {
                self.metrics.nodata_total.fetch_add(1, Ordering::Relaxed);
                existing_types.retain(|&rt| rt != qtype);
                self.build_nodata_response(
                    query,
                    Some(zone),
                    qname,
                    &existing_types,
                    do_bit,
                    now_unix,
                    ecs_opt,
                    reply_cookie,
                    geo_decision_used,
                )
            }
            ResolveResolution::NxDomain {
                closest_encloser,
                has_wildcard,
            } => {
                self.metrics.nxdomain_total.fetch_add(1, Ordering::Relaxed);
                self.build_nxdomain_response(
                    query,
                    zone,
                    qname,
                    &closest_encloser,
                    has_wildcard,
                    do_bit,
                    now_unix,
                    ecs_opt,
                    reply_cookie,
                )
            }
            ResolveResolution::ServFail => {
                self.metrics.servfail_total.fetch_add(1, Ordering::Relaxed);
                self.finalize_simple(query, RCode::ServFail, true, ecs_opt, reply_cookie, false)
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn resolve_in_zone(
        &self,
        snapshot: &ZoneSnapshot,
        health_index: &GslbHealthIndex,
        zone: &ZoneEntry,
        qname: &DnsName,
        qtype: RecordType,
        geo: &mut LazyGeo<'_>,
        target_ip: IpAddr,
        do_bit: bool,
    ) -> ResolveResolution {
        let is_apex = *qname == zone.origin;

        // RFC 4035 §3.1.4.1: Zone Apex DS query MUST return NODATA.
        if is_apex && qtype == RecordType::DS {
            let existing = zone.existing_types_at(qname, &snapshot.gslb_pools);
            return ResolveResolution::NoData {
                existing_types: existing,
                geo_decision_used: false,
            };
        }

        // Zone Apex DNSKEY query.
        if is_apex && qtype == RecordType::DNSKEY {
            if zone.config.dnssec_enabled
                && let Some(signing) = &zone.signing_state
            {
                let items = signing
                    .dnskey_records()
                    .into_iter()
                    .map(|record| AnswerItem {
                        record,
                        signing_zone_id: Some(zone.config.id.clone()),
                        signed_owner: zone.origin.clone(),
                        already_signed: false,
                    })
                    .collect();
                return ResolveResolution::Positive {
                    items,
                    geo_decision_used: false,
                };
            }
            let existing = zone.existing_types_at(qname, &snapshot.gslb_pools);
            return ResolveResolution::NoData {
                existing_types: existing,
                geo_decision_used: false,
            };
        }

        // Exact owner or ENT match (RFC 4592: never fall back to wildcard on exact/ENT match).
        if zone.name_exists(qname) {
            return self.resolve_matched_owner(
                snapshot,
                health_index,
                zone,
                qname,
                qname,
                qtype,
                geo,
                target_ip,
                is_apex,
            );
        }

        // Wildcard matching per RFC 4592 closest encloser rule.
        if !(zone.has_wildcards || do_bit && zone.config.dnssec_enabled) {
            return ResolveResolution::NxDomain {
                closest_encloser: zone.origin.clone(),
                has_wildcard: false,
            };
        }
        let closest_encloser = zone.find_closest_encloser(qname);
        if zone.has_wildcards
            && let Ok(wildcard_name) = closest_encloser.prepend_label(b"*")
            && zone.owners.contains_key(&wildcard_name)
        {
            return self.resolve_matched_owner(
                snapshot,
                health_index,
                zone,
                qname,
                &wildcard_name,
                qtype,
                geo,
                target_ip,
                false,
            );
        }

        ResolveResolution::NxDomain {
            closest_encloser,
            has_wildcard: false,
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn resolve_matched_owner(
        &self,
        snapshot: &ZoneSnapshot,
        health_index: &GslbHealthIndex,
        zone: &ZoneEntry,
        response_owner: &DnsName,
        source_owner: &DnsName,
        qtype: RecordType,
        geo: &mut LazyGeo<'_>,
        target_ip: IpAddr,
        is_apex: bool,
    ) -> ResolveResolution {
        let mut items = Vec::new();
        let mut geo_used = false;

        if is_apex {
            collect_apex_synthesized(zone, response_owner, qtype, &mut items);
        }

        if let Some(owner_set) = zone.owners.get(source_owner) {
            let (filtered, filter_geo_used) = filter_records_by_view(&owner_set.records, geo);
            if filter_geo_used {
                geo_used = true;
            }

            if !is_apex
                && let Some(cname_rec) = filtered
                    .iter()
                    .find(|r| matches!(r.payload, StoredRecordPayload::Static(RData::CNAME(_))))
                && let StoredRecordPayload::Static(RData::CNAME(target)) = &cname_rec.payload
            {
                items.push(AnswerItem {
                    record: DnsRecord::new(
                        response_owner.clone(),
                        cname_rec.ttl,
                        RData::CNAME(target.clone()),
                    ),
                    signing_zone_id: Some(zone.config.id.clone()),
                    signed_owner: source_owner.clone(),
                    already_signed: false,
                });
                if qtype != RecordType::CNAME && qtype != RecordType::ANY {
                    let chased = self.chase_cname_chain(
                        snapshot,
                        health_index,
                        response_owner,
                        target,
                        qtype,
                        geo,
                        target_ip,
                    );
                    if chased.servfail {
                        return ResolveResolution::ServFail;
                    }
                    if chased.geo_used {
                        geo_used = true;
                    }
                    items.extend(chased.items);
                }
                return ResolveResolution::Positive {
                    items,
                    geo_decision_used: geo_used,
                };
            }

            let mut saw_servfail = false;
            for rec in filtered {
                let step = self.evaluate_owner_record(
                    snapshot,
                    health_index,
                    zone,
                    rec,
                    response_owner,
                    source_owner,
                    qtype,
                    geo,
                    target_ip,
                    is_apex,
                );
                match step {
                    RecordEval::Add {
                        items: extra,
                        geo_used: step_geo,
                    } => {
                        if step_geo {
                            geo_used = true;
                        }
                        items.extend(extra);
                    }
                    RecordEval::ServFail => saw_servfail = true,
                    RecordEval::FatalServFail => return ResolveResolution::ServFail,
                    RecordEval::Skip => {}
                }
            }

            if items.is_empty() && saw_servfail {
                return ResolveResolution::ServFail;
            }
        }

        if items.is_empty() {
            let existing = zone.existing_types_at(source_owner, &snapshot.gslb_pools);
            ResolveResolution::NoData {
                existing_types: existing,
                geo_decision_used: geo_used,
            }
        } else {
            ResolveResolution::Positive {
                items,
                geo_decision_used: geo_used,
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn evaluate_owner_record(
        &self,
        snapshot: &ZoneSnapshot,
        health_index: &GslbHealthIndex,
        zone: &ZoneEntry,
        rec: &StoredRecord,
        response_owner: &DnsName,
        source_owner: &DnsName,
        qtype: RecordType,
        geo: &mut LazyGeo<'_>,
        target_ip: IpAddr,
        is_apex: bool,
    ) -> RecordEval {
        match &rec.payload {
            StoredRecordPayload::Static(rdata) => {
                if is_apex && rdata.record_type() == RecordType::NS {
                    return RecordEval::Skip;
                }
                if qtype == RecordType::ANY || rdata.record_type() == qtype {
                    return RecordEval::Add {
                        items: vec![AnswerItem {
                            record: DnsRecord::new(response_owner.clone(), rec.ttl, rdata.clone()),
                            signing_zone_id: Some(zone.config.id.clone()),
                            signed_owner: source_owner.clone(),
                            already_signed: false,
                        }],
                        geo_used: false,
                    };
                }
                RecordEval::Skip
            }
            StoredRecordPayload::Alias {
                target_name,
                gslb_pool_id,
            } => self.evaluate_alias_record(
                snapshot,
                health_index,
                &zone.config.id,
                response_owner,
                source_owner,
                qtype,
                geo,
                target_ip,
                target_name.as_ref(),
                gslb_pool_id.as_ref(),
            ),
            StoredRecordPayload::GslbPool {
                pool_id,
                synthesize_https,
                https_alpn,
                https_port,
            } => self.evaluate_gslb_record(
                snapshot,
                health_index,
                &zone.config.id,
                response_owner,
                source_owner,
                qtype,
                geo,
                target_ip,
                pool_id,
                *synthesize_https,
                https_alpn,
                *https_port,
            ),
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn evaluate_alias_record(
        &self,
        snapshot: &ZoneSnapshot,
        health_index: &GslbHealthIndex,
        zone_id: &DnsZoneId,
        response_owner: &DnsName,
        source_owner: &DnsName,
        qtype: RecordType,
        geo: &mut LazyGeo<'_>,
        target_ip: IpAddr,
        target_name: Option<&DnsName>,
        gslb_pool_id: Option<&nozdormu_proto::GslbPoolId>,
    ) -> RecordEval {
        if let Some(pool_id) = gslb_pool_id {
            return match self.schedule_alias_pool_items(
                snapshot,
                health_index,
                response_owner,
                source_owner,
                zone_id,
                pool_id,
                qtype,
                geo,
                target_ip,
                false,
            ) {
                AliasFlattenResult::Ok { records, geo_used } => RecordEval::Add {
                    items: records,
                    geo_used,
                },
                AliasFlattenResult::LoopOrDepth => RecordEval::FatalServFail,
                AliasFlattenResult::ServFail => RecordEval::ServFail,
                AliasFlattenResult::NoData => RecordEval::Skip,
            };
        }

        let Some(target) = target_name else {
            return RecordEval::Skip;
        };
        if !matches!(
            qtype,
            RecordType::A | RecordType::AAAA | RecordType::HTTPS | RecordType::ANY
        ) {
            return RecordEval::Skip;
        }
        match self.flatten_alias_target(
            snapshot,
            health_index,
            response_owner,
            source_owner,
            zone_id,
            target,
            qtype,
            geo,
            target_ip,
        ) {
            AliasFlattenResult::Ok { records, geo_used } => RecordEval::Add {
                items: records,
                geo_used,
            },
            AliasFlattenResult::LoopOrDepth => RecordEval::FatalServFail,
            AliasFlattenResult::ServFail => RecordEval::ServFail,
            AliasFlattenResult::NoData => RecordEval::Skip,
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn evaluate_gslb_record(
        &self,
        snapshot: &ZoneSnapshot,
        health_index: &GslbHealthIndex,
        zone_id: &DnsZoneId,
        response_owner: &DnsName,
        source_owner: &DnsName,
        qtype: RecordType,
        geo: &mut LazyGeo<'_>,
        target_ip: IpAddr,
        pool_id: &nozdormu_proto::GslbPoolId,
        synthesize_https: bool,
        https_alpn: &[String],
        https_port: Option<u16>,
    ) -> RecordEval {
        let kinds: &[GslbQueryKind] = if qtype == RecordType::ANY {
            if synthesize_https {
                &[GslbQueryKind::A, GslbQueryKind::AAAA, GslbQueryKind::Https]
            } else {
                &[GslbQueryKind::A, GslbQueryKind::AAAA]
            }
        } else {
            match query_kind_from_rtype(qtype) {
                Some(GslbQueryKind::A) => &[GslbQueryKind::A],
                Some(GslbQueryKind::AAAA) => &[GslbQueryKind::AAAA],
                Some(GslbQueryKind::Https) => &[GslbQueryKind::Https],
                None => &[],
            }
        };

        if kinds.is_empty() {
            return RecordEval::Skip;
        }
        let geo_ref = geo.get();

        let mut items = Vec::new();
        let mut geo_used = false;
        let mut saw_servfail = false;
        for &kind in kinds {
            match schedule_gslb_pool_ref(
                snapshot,
                health_index,
                &self.prober_health,
                &self.metrics,
                pool_id,
                response_owner,
                kind,
                geo_ref,
                target_ip,
                synthesize_https,
                https_alpn,
                https_port,
            ) {
                ScheduleOutcome::Answers {
                    records,
                    geo_decision_used,
                } => {
                    if geo_decision_used {
                        geo_used = true;
                    }
                    for record in records {
                        items.push(AnswerItem {
                            record,
                            signing_zone_id: Some(zone_id.clone()),
                            signed_owner: source_owner.clone(),
                            already_signed: false,
                        });
                    }
                }
                ScheduleOutcome::EmptyFamilyNoData => {}
                ScheduleOutcome::ServFail => saw_servfail = true,
            }
        }
        if items.is_empty() && saw_servfail {
            RecordEval::ServFail
        } else if items.is_empty() {
            RecordEval::Skip
        } else {
            RecordEval::Add { items, geo_used }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn chase_cname_chain(
        &self,
        snapshot: &ZoneSnapshot,
        health_index: &GslbHealthIndex,
        initial_owner: &DnsName,
        initial_target: &DnsName,
        qtype: RecordType,
        geo: &mut LazyGeo<'_>,
        target_ip: IpAddr,
    ) -> ChasedResult {
        let mut visited = HashSet::new();
        visited.insert(initial_owner.to_canonical());

        let mut current = initial_target.to_canonical();
        let mut out = ChasedResult::default();

        for _ in 0..MAX_ALIAS_HOPS {
            if !visited.insert(current.clone()) {
                break;
            }
            let Some(target_zone) = snapshot.find_zone(&current) else {
                break;
            };
            let is_apex = current == target_zone.origin;
            let source_owner = if target_zone.name_exists(&current) {
                current.clone()
            } else if target_zone.has_wildcards {
                let ce = target_zone.find_closest_encloser(&current);
                if let Ok(wc) = ce.prepend_label(b"*")
                    && target_zone.owners.contains_key(&wc)
                {
                    wc
                } else {
                    break;
                }
            } else {
                break;
            };

            let Some(owner_set) = target_zone.owners.get(&source_owner) else {
                break;
            };
            let (filtered, filter_geo) = filter_records_by_view(&owner_set.records, geo);
            if filter_geo {
                out.geo_used = true;
            }

            if !is_apex
                && let Some(next_cname) = filtered.iter().find_map(|r| match &r.payload {
                    StoredRecordPayload::Static(RData::CNAME(next)) => Some((r.ttl, next.clone())),
                    _ => None,
                })
            {
                out.items.push(AnswerItem {
                    record: DnsRecord::new(
                        current.clone(),
                        next_cname.0,
                        RData::CNAME(next_cname.1.clone()),
                    ),
                    signing_zone_id: Some(target_zone.config.id.clone()),
                    signed_owner: source_owner,
                    already_signed: false,
                });
                current = next_cname.1.to_canonical();
                continue;
            }

            // Terminal target in zone: collect matching records for `qtype`.
            match self.resolve_matched_owner(
                snapshot,
                health_index,
                target_zone,
                &current,
                &source_owner,
                qtype,
                geo,
                target_ip,
                is_apex,
            ) {
                ResolveResolution::Positive {
                    items,
                    geo_decision_used,
                } => {
                    if geo_decision_used {
                        out.geo_used = true;
                    }
                    out.items.extend(items);
                }
                ResolveResolution::ServFail => {
                    out.servfail = true;
                }
                ResolveResolution::NoData { .. } | ResolveResolution::NxDomain { .. } => {}
            }
            break;
        }

        out
    }

    #[allow(clippy::too_many_arguments)]
    fn flatten_alias_target(
        &self,
        snapshot: &ZoneSnapshot,
        health_index: &GslbHealthIndex,
        response_owner: &DnsName,
        alias_signed_owner: &DnsName,
        alias_zone_id: &DnsZoneId,
        initial_target: &DnsName,
        qtype: RecordType,
        geo: &mut LazyGeo<'_>,
        target_ip: IpAddr,
    ) -> AliasFlattenResult {
        let mut visited = HashSet::new();
        visited.insert(response_owner.to_canonical());

        let mut current = initial_target.to_canonical();
        let mut geo_used = false;

        for _ in 0..MAX_ALIAS_HOPS {
            if !visited.insert(current.clone()) {
                return AliasFlattenResult::LoopOrDepth;
            }
            let Some(target_zone) = snapshot.find_zone(&current) else {
                return AliasFlattenResult::NoData;
            };
            let is_apex = current == target_zone.origin;
            let Some(source_owner) = resolve_zone_source_owner(target_zone, &current) else {
                return AliasFlattenResult::NoData;
            };
            let Some(owner_set) = target_zone.owners.get(&source_owner) else {
                return AliasFlattenResult::NoData;
            };
            let (filtered, filter_geo) = filter_records_by_view(&owner_set.records, geo);
            if filter_geo {
                geo_used = true;
            }

            if !is_apex && let Some(next) = find_cname_target(&filtered) {
                current = next;
                continue;
            }

            if let Some((next_target, next_pool)) = find_alias_payload(&filtered) {
                if let Some(pool_id) = next_pool {
                    return self.schedule_alias_pool_items(
                        snapshot,
                        health_index,
                        response_owner,
                        alias_signed_owner,
                        alias_zone_id,
                        &pool_id,
                        qtype,
                        geo,
                        target_ip,
                        geo_used,
                    );
                }
                if let Some(next) = next_target {
                    current = next;
                    continue;
                }
            }

            return self.flatten_terminal_records(
                snapshot,
                health_index,
                target_zone,
                &current,
                &source_owner,
                response_owner,
                alias_signed_owner,
                alias_zone_id,
                qtype,
                geo,
                target_ip,
                is_apex,
                geo_used,
            );
        }

        AliasFlattenResult::LoopOrDepth
    }

    #[allow(clippy::too_many_arguments)]
    fn flatten_terminal_records(
        &self,
        snapshot: &ZoneSnapshot,
        health_index: &GslbHealthIndex,
        target_zone: &ZoneEntry,
        current: &DnsName,
        source_owner: &DnsName,
        response_owner: &DnsName,
        alias_signed_owner: &DnsName,
        alias_zone_id: &DnsZoneId,
        qtype: RecordType,
        geo: &mut LazyGeo<'_>,
        target_ip: IpAddr,
        is_apex: bool,
        geo_used: bool,
    ) -> AliasFlattenResult {
        match self.resolve_matched_owner(
            snapshot,
            health_index,
            target_zone,
            current,
            source_owner,
            qtype,
            geo,
            target_ip,
            is_apex,
        ) {
            ResolveResolution::Positive {
                items,
                geo_decision_used,
            } => {
                let flattened = items
                    .into_iter()
                    .filter(|i| {
                        matches!(
                            i.record.rtype,
                            RecordType::A | RecordType::AAAA | RecordType::HTTPS
                        )
                    })
                    .map(|mut i| {
                        i.record.name = response_owner.clone();
                        i.signing_zone_id = Some(alias_zone_id.clone());
                        i.signed_owner = alias_signed_owner.clone();
                        i
                    })
                    .collect::<Vec<_>>();
                if flattened.is_empty() {
                    AliasFlattenResult::NoData
                } else {
                    AliasFlattenResult::Ok {
                        records: flattened,
                        geo_used: geo_used || geo_decision_used,
                    }
                }
            }
            ResolveResolution::ServFail => AliasFlattenResult::ServFail,
            ResolveResolution::NoData { .. } | ResolveResolution::NxDomain { .. } => {
                AliasFlattenResult::NoData
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn schedule_alias_pool_items(
        &self,
        snapshot: &ZoneSnapshot,
        health_index: &GslbHealthIndex,
        response_owner: &DnsName,
        alias_signed_owner: &DnsName,
        alias_zone_id: &DnsZoneId,
        pool_id: &nozdormu_proto::GslbPoolId,
        qtype: RecordType,
        geo: &mut LazyGeo<'_>,
        target_ip: IpAddr,
        mut geo_used: bool,
    ) -> AliasFlattenResult {
        let query_kinds: &[GslbQueryKind] = match qtype {
            RecordType::A => &[GslbQueryKind::A],
            RecordType::AAAA => &[GslbQueryKind::AAAA],
            RecordType::HTTPS => &[GslbQueryKind::Https],
            RecordType::ANY => &[GslbQueryKind::A, GslbQueryKind::AAAA, GslbQueryKind::Https],
            _ => &[],
        };
        if query_kinds.is_empty() {
            return AliasFlattenResult::NoData;
        }
        let geo_ref = geo.get();
        let mut out = Vec::new();
        let mut saw_servfail = false;
        for &kind in query_kinds {
            match schedule_gslb_pool_ref(
                snapshot,
                health_index,
                &self.prober_health,
                &self.metrics,
                pool_id,
                response_owner,
                kind,
                geo_ref,
                target_ip,
                true,
                &[],
                None,
            ) {
                ScheduleOutcome::Answers {
                    records,
                    geo_decision_used,
                } => {
                    if geo_decision_used {
                        geo_used = true;
                    }
                    for record in records {
                        out.push(AnswerItem {
                            record,
                            signing_zone_id: Some(alias_zone_id.clone()),
                            signed_owner: alias_signed_owner.clone(),
                            already_signed: false,
                        });
                    }
                }
                ScheduleOutcome::EmptyFamilyNoData => {}
                ScheduleOutcome::ServFail => {
                    saw_servfail = true;
                }
            }
        }
        if out.is_empty() && saw_servfail {
            AliasFlattenResult::ServFail
        } else if out.is_empty() {
            AliasFlattenResult::NoData
        } else {
            AliasFlattenResult::Ok {
                records: out,
                geo_used,
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn build_positive_response(
        &self,
        query: &DnsMessage,
        snapshot: &ZoneSnapshot,
        items: Vec<AnswerItem>,
        do_bit: bool,
        now_unix: u32,
        ecs_opt: Option<ClientSubnet>,
        reply_cookie: Option<DnsCookie>,
        geo_decision_used: bool,
    ) -> DnsMessage {
        let mut resp = DnsMessage::new_response(query, RCode::NoError);
        resp.header.aa = true;

        // Partition items into ordered RRsets keyed by (owner, rtype).
        let mut groups: Vec<AnswerGroup> = Vec::new();
        for item in items {
            let owner = if item.record.name.is_canonical() {
                item.record.name.clone()
            } else {
                item.record.name.to_canonical()
            };
            let rtype = item.record.rtype;
            if let Some(group) = groups
                .iter_mut()
                .find(|g| g.owner == owner && g.rtype == rtype)
            {
                group.records.push(item.record);
            } else {
                groups.push(AnswerGroup {
                    owner,
                    rtype,
                    signing_zone_id: item.signing_zone_id,
                    signed_owner: item.signed_owner,
                    already_signed: item.already_signed,
                    records: vec![item.record],
                });
            }
        }

        let mut touched_rrsig_cache = false;
        for mut group in groups {
            let min_ttl = group.records.iter().map(|r| r.ttl).min().unwrap_or(0);
            for rr in &mut group.records {
                rr.ttl = min_ttl;
            }
            resp.answers.extend(group.records.iter().cloned());

            if do_bit
                && !group.already_signed
                && let Some(zid) = &group.signing_zone_id
                && let Some(zone) = snapshot.zones.get(zid)
                && zone.config.dnssec_enabled
                && let Some(signing) = &zone.signing_state
            {
                touched_rrsig_cache = true;
                let sig_result = if group.rtype == RecordType::DNSKEY && group.owner == zone.origin
                {
                    signing
                        .dnskey_rrsig(now_unix, Some(&self.rrsig_cache))
                        .map(|rrsig| {
                            DnsRecord::new(
                                zone.origin.clone(),
                                signing.dnskey_ttl(),
                                RData::RRSIG(rrsig),
                            )
                        })
                } else {
                    signing.sign_rrset_record(
                        &group.owner,
                        &group.signed_owner,
                        &group.records,
                        min_ttl,
                        now_unix,
                        Some(&self.rrsig_cache),
                    )
                };
                match sig_result {
                    Ok(sig_rec) => resp.answers.push(sig_rec),
                    Err(err) => {
                        tracing::warn!(error = %err, owner = %group.owner, "DNSSEC RRset signing failed");
                    }
                }
            }
        }

        if touched_rrsig_cache {
            self.sync_cache_metrics();
        }
        attach_edns(&mut resp, query, ecs_opt, reply_cookie, geo_decision_used);
        resp
    }

    #[allow(clippy::too_many_arguments)]
    fn build_nodata_response(
        &self,
        query: &DnsMessage,
        zone: Option<&ZoneEntry>,
        qname: &DnsName,
        existing_types: &[RecordType],
        do_bit: bool,
        now_unix: u32,
        ecs_opt: Option<ClientSubnet>,
        reply_cookie: Option<DnsCookie>,
        geo_decision_used: bool,
    ) -> DnsMessage {
        let mut resp = DnsMessage::new_response(query, RCode::NoError);
        resp.header.aa = zone.is_some();

        if let Some(z) = zone {
            let soa_ttl = z.soa_ttl();
            let soa_rec = DnsRecord::new(z.origin.clone(), soa_ttl, z.soa_rdata());
            resp.authorities.push(soa_rec.clone());

            if do_bit
                && z.config.dnssec_enabled
                && let Some(signing) = &z.signing_state
            {
                match signing.sign_rrset_record(
                    &z.origin,
                    &z.origin,
                    std::slice::from_ref(&soa_rec),
                    soa_ttl,
                    now_unix,
                    Some(&self.rrsig_cache),
                ) {
                    Ok(sig) => resp.authorities.push(sig),
                    Err(err) => {
                        tracing::warn!(error = %err, zone = %z.origin, "failed to sign NODATA SOA");
                    }
                }

                match build_nodata_nsec(
                    signing,
                    qname,
                    existing_types,
                    soa_ttl,
                    now_unix,
                    Some(&self.rrsig_cache),
                ) {
                    Ok(proof) => resp.authorities.extend(proof.records),
                    Err(err) => {
                        tracing::warn!(error = %err, qname = %qname, "failed to build NODATA NSEC");
                    }
                }
                self.sync_cache_metrics();
            }
        }

        attach_edns(&mut resp, query, ecs_opt, reply_cookie, geo_decision_used);
        resp
    }

    #[allow(clippy::too_many_arguments)]
    fn build_nxdomain_response(
        &self,
        query: &DnsMessage,
        zone: &ZoneEntry,
        qname: &DnsName,
        closest_encloser: &DnsName,
        has_wildcard: bool,
        do_bit: bool,
        now_unix: u32,
        ecs_opt: Option<ClientSubnet>,
        reply_cookie: Option<DnsCookie>,
    ) -> DnsMessage {
        let mut resp = DnsMessage::new_response(query, RCode::NxDomain);
        resp.header.aa = true;

        let soa_ttl = zone.soa_ttl();
        let soa_rec = DnsRecord::new(zone.origin.clone(), soa_ttl, zone.soa_rdata());
        resp.authorities.push(soa_rec.clone());

        if do_bit
            && zone.config.dnssec_enabled
            && let Some(signing) = &zone.signing_state
        {
            match signing.sign_rrset_record(
                &zone.origin,
                &zone.origin,
                std::slice::from_ref(&soa_rec),
                soa_ttl,
                now_unix,
                Some(&self.rrsig_cache),
            ) {
                Ok(sig) => resp.authorities.push(sig),
                Err(err) => {
                    tracing::warn!(error = %err, zone = %zone.origin, "failed to sign NXDOMAIN SOA");
                }
            }

            match build_nxdomain_nsec(
                signing,
                qname,
                closest_encloser,
                has_wildcard,
                soa_ttl,
                now_unix,
                Some(&self.rrsig_cache),
            ) {
                Ok(proof) => resp.authorities.extend(proof.records),
                Err(err) => {
                    tracing::warn!(error = %err, qname = %qname, "failed to build NXDOMAIN NSEC");
                }
            }
            self.sync_cache_metrics();
        }

        attach_edns(&mut resp, query, ecs_opt, reply_cookie, false);
        resp
    }

    fn finalize_simple(
        &self,
        query: &DnsMessage,
        rcode: RCode,
        aa: bool,
        ecs_opt: Option<ClientSubnet>,
        reply_cookie: Option<DnsCookie>,
        geo_decision_used: bool,
    ) -> DnsMessage {
        let _ = self;
        let mut resp = DnsMessage::new_response(query, rcode);
        resp.header.aa = aa;
        attach_edns(&mut resp, query, ecs_opt, reply_cookie, geo_decision_used);
        resp
    }

    fn sync_cache_metrics(&self) {
        let stats = self.rrsig_cache.stats();
        self.metrics.sync_rrsig_cache(stats.hits, stats.misses);
    }
}

fn build_message_from_fast_query(fast: &FastQuery<'_>) -> DnsMessage {
    let orig_name = DnsName::from_raw_wire(fast.raw_qname_wire)
        .unwrap_or_else(|_| fast.canonical_qname.clone());
    DnsMessage {
        header: fast.header,
        questions: vec![DnsQuestion {
            name: orig_name,
            qtype: fast.qtype,
            qclass: fast.qclass,
        }],
        answers: Vec::new(),
        authorities: Vec::new(),
        additionals: Vec::new(),
        edns: fast.edns.map(|e| {
            let mut options = Vec::new();
            if let Some(ecs) = e.ecs {
                options.push(EdnsOption::ClientSubnet(ecs));
            }
            if let Some(cookie) = e.cookie {
                options.push(EdnsOption::Cookie(cookie));
            }
            Edns0Opt {
                udp_payload_size: e.udp_payload_size,
                extended_rcode: e.extended_rcode,
                version: e.version,
                do_bit: e.do_bit,
                options,
            }
        }),
    }
}

fn lookup_precompiled_static<'a>(
    zone: &'a ZoneEntry,
    fast: &FastQuery<'_>,
) -> Option<&'a PrecompiledRrset> {
    if fast.canonical_qname == zone.origin {
        if fast.raw_qname_wire.len() != zone.origin.as_wire().len() {
            return None;
        }
        return zone
            .apex_precompiled_static
            .as_ref()
            .and_then(|map| map.get(&fast.qtype));
    }

    if let Some(owner_set) = zone.owners.get(&fast.canonical_qname) {
        if fast.raw_qname_wire.len() != fast.canonical_qname.as_wire().len() {
            return None;
        }
        return owner_set
            .precompiled_static
            .as_ref()
            .and_then(|map| map.get(&fast.qtype));
    }

    if zone.empty_non_terminals.contains(&fast.canonical_qname) || !zone.has_wildcards {
        return None;
    }

    let ce = zone.find_closest_encloser(&fast.canonical_qname);
    let wc = ce.prepend_label(b"*").ok()?;
    zone.owners
        .get(&wc)
        .and_then(|set| set.precompiled_static.as_ref())
        .and_then(|map| map.get(&fast.qtype))
}

struct LazyGeo<'a> {
    state: &'a GeoState,
    target_ip: IpAddr,
    cached: Option<GeoLookupRef<'a>>,
}

impl<'a> LazyGeo<'a> {
    const fn new(state: &'a GeoState, target_ip: IpAddr) -> Self {
        Self {
            state,
            target_ip,
            cached: None,
        }
    }

    fn get(&mut self) -> &GeoLookupRef<'a> {
        self.cached
            .get_or_insert_with(|| self.state.lookup_ref(self.target_ip))
    }
}

fn attach_edns(
    resp: &mut DnsMessage,
    query: &DnsMessage,
    ecs_opt: Option<ClientSubnet>,
    reply_cookie: Option<DnsCookie>,
    geo_decision_used: bool,
) {
    let Some(req_edns) = &query.edns else {
        return;
    };
    let mut options = Vec::new();
    if let Some(ecs) = ecs_opt {
        let scope =
            compute_ecs_scope_prefix_len(ecs.address, ecs.source_prefix_len, geo_decision_used);
        if let Ok(reply_ecs) = ClientSubnet::new(ecs.address, ecs.source_prefix_len, scope) {
            options.push(EdnsOption::ClientSubnet(reply_ecs));
        }
    }
    if let Some(cookie) = reply_cookie {
        options.push(EdnsOption::Cookie(cookie));
    }
    resp.edns = Some(Edns0Opt {
        udp_payload_size: SERVER_EDNS_UDP_SIZE,
        extended_rcode: 0,
        version: 0,
        do_bit: req_edns.do_bit,
        options,
    });
}

fn collect_apex_synthesized(
    zone: &ZoneEntry,
    response_owner: &DnsName,
    qtype: RecordType,
    items: &mut Vec<AnswerItem>,
) {
    if qtype == RecordType::SOA || qtype == RecordType::ANY {
        items.push(AnswerItem {
            record: DnsRecord::new(response_owner.clone(), zone.soa_ttl(), zone.soa_rdata()),
            signing_zone_id: Some(zone.config.id.clone()),
            signed_owner: zone.origin.clone(),
            already_signed: false,
        });
    }
    if qtype == RecordType::NS || qtype == RecordType::ANY {
        for ns in &zone.ns_targets {
            items.push(AnswerItem {
                record: DnsRecord::new(
                    response_owner.clone(),
                    zone.ns_ttl(),
                    RData::NS(ns.clone()),
                ),
                signing_zone_id: Some(zone.config.id.clone()),
                signed_owner: zone.origin.clone(),
                already_signed: false,
            });
        }
    }
    if qtype == RecordType::ANY
        && zone.config.dnssec_enabled
        && let Some(signing) = &zone.signing_state
    {
        for record in signing.dnskey_records() {
            items.push(AnswerItem {
                record,
                signing_zone_id: Some(zone.config.id.clone()),
                signed_owner: zone.origin.clone(),
                already_signed: false,
            });
        }
    }
}

fn resolve_zone_source_owner(zone: &ZoneEntry, name: &DnsName) -> Option<DnsName> {
    if zone.name_exists(name) {
        return Some(name.clone());
    }
    if !zone.has_wildcards {
        return None;
    }
    let ce = zone.find_closest_encloser(name);
    let wc = ce.prepend_label(b"*").ok()?;
    zone.owners.contains_key(&wc).then_some(wc)
}

fn find_cname_target(filtered: &[&StoredRecord]) -> Option<DnsName> {
    filtered.iter().find_map(|r| match &r.payload {
        StoredRecordPayload::Static(RData::CNAME(t)) => Some(t.to_canonical()),
        _ => None,
    })
}

fn find_alias_payload(
    filtered: &[&StoredRecord],
) -> Option<(Option<DnsName>, Option<nozdormu_proto::GslbPoolId>)> {
    filtered.iter().find_map(|r| match &r.payload {
        StoredRecordPayload::Alias {
            target_name,
            gslb_pool_id,
        } => Some((
            target_name.as_ref().map(DnsName::to_canonical),
            gslb_pool_id.clone(),
        )),
        _ => None,
    })
}

enum RecordEval {
    Add {
        items: Vec<AnswerItem>,
        geo_used: bool,
    },
    ServFail,
    FatalServFail,
    Skip,
}

fn filter_records_by_view<'a>(
    records: &'a [StoredRecord],
    geo: &mut LazyGeo<'_>,
) -> (Vec<&'a StoredRecord>, bool) {
    let has_specific = records
        .iter()
        .any(|r| r.geo_view.is_some() || !r.asn_filter.is_empty());

    if !has_specific {
        return (records.iter().collect(), false);
    }

    let geo_ref = geo.get();
    let specific_matches: Vec<&StoredRecord> = records
        .iter()
        .filter(|r| {
            (r.geo_view.is_some() || !r.asn_filter.is_empty()) && record_matches_geo(r, geo_ref)
        })
        .collect();

    if !specific_matches.is_empty() {
        return (specific_matches, true);
    }

    let defaults: Vec<&StoredRecord> = records
        .iter()
        .filter(|r| r.geo_view.is_none() && r.asn_filter.is_empty())
        .collect();
    (defaults, !geo_ref.is_empty())
}

fn record_matches_geo(rec: &StoredRecord, geo: &GeoLookupRef<'_>) -> bool {
    let asn_ok = if rec.asn_filter.is_empty() {
        true
    } else {
        geo.asn.is_some_and(|asn| rec.asn_filter.contains(&asn))
    };

    let view_ok = match &rec.geo_view {
        None => true,
        Some(view) => {
            geo.isp_tag.is_some_and(|t| t.eq_ignore_ascii_case(view))
                || geo.country.is_some_and(|c| c.eq_ignore_ascii_case(view))
                || geo.region.is_some_and(|r| r.eq_ignore_ascii_case(view))
        }
    };

    asn_ok && view_ok
}

#[derive(Debug, Clone)]
struct AnswerItem {
    record: DnsRecord,
    signing_zone_id: Option<DnsZoneId>,
    signed_owner: DnsName,
    already_signed: bool,
}

#[derive(Debug, Clone)]
struct AnswerGroup {
    owner: DnsName,
    rtype: RecordType,
    signing_zone_id: Option<DnsZoneId>,
    signed_owner: DnsName,
    already_signed: bool,
    records: Vec<DnsRecord>,
}

#[derive(Debug, Default)]
struct ChasedResult {
    items: Vec<AnswerItem>,
    geo_used: bool,
    servfail: bool,
}

#[derive(Debug)]
enum AliasFlattenResult {
    Ok {
        records: Vec<AnswerItem>,
        geo_used: bool,
    },
    LoopOrDepth,
    ServFail,
    NoData,
}

#[derive(Debug)]
enum ResolveResolution {
    Positive {
        items: Vec<AnswerItem>,
        geo_decision_used: bool,
    },
    NoData {
        existing_types: Vec<RecordType>,
        geo_decision_used: bool,
    },
    NxDomain {
        closest_encloser: DnsName,
        has_wildcard: bool,
    },
    ServFail,
}
