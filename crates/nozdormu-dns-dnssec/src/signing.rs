//! `RFC 4034` §6.2 / §6.3 canonical `RRset` serialization and [`ZoneSigningState`] online signer.

use std::hash::{Hash, Hasher};

use nozdormu_dns_wire::{
    DnsKeyData, DnsName, DnsRecord, DsData, NsecData, RData, RecordClass, RecordType, RrsigData,
    try_encode_canonical_rdata,
};
use rustc_hash::FxHasher;

use crate::cache::{
    DEFAULT_EXPIRATION_HORIZON_SECS, DEFAULT_INCEPTION_BACKDATE_SECS, DEFAULT_SIG_SLOT_SECS,
    RrsigCacheKey, ShardedRrsigCache, compute_slot_window,
};
use crate::error::{DnssecError, ensure_same_rrtype};
use crate::key::{
    DNSKEY_FLAGS_KSK, DNSKEY_FLAGS_ZSK, DNSSEC_ALG_ECDSAP256SHA256, DnssecKeyPair, compute_ds_data,
    compute_key_tag, dnskey_wire_rdata,
};

/// Default `TTL` used for synthesized `DNSKEY` records if none is explicitly configured.
pub const DEFAULT_DNSKEY_TTL: u32 = 3600;

/// Computes `RFC 4034` §3.1.3 `RRSIG.labels` for `owner`.
///
/// For wildcard owner names (`*.sub.example.`), the leading `"*"` label is excluded (`2` here),
/// whereas non-wildcard names return `owner.labels_count_without_root()`.
#[must_use]
pub fn compute_rrsig_labels(owner: &DnsName) -> u8 {
    let count = owner.labels_count_without_root();
    if owner.is_wildcard() {
        count.saturating_sub(1)
    } else {
        count
    }
}

/// Computes `RFC 4034` §6.2 / §6.3 canonical sorted `RDATA` slices for an `RRset`.
///
/// Each `RR` is encoded in canonical form (`try_encode_canonical_rdata`), sorted lexicographically
/// by raw `RDATA` bytes (not `RDLENGTH || RDATA`), and deduplicated per `RFC 4034` §6.3.
///
/// # Errors
///
/// Returns [`DnssecError::InvalidRrset`] if `records` is empty or contains mismatched types/classes,
/// or [`DnssecError::Wire`] if canonical `RDATA` encoding fails.
pub fn canonical_sorted_rdatas(
    expected_type: RecordType,
    records: &[DnsRecord],
) -> Result<(RecordClass, Vec<Vec<u8>>), DnssecError> {
    if records.is_empty() {
        return Err(DnssecError::InvalidRrset(
            "RRset must not be empty".to_owned(),
        ));
    }
    let rclass = records[0].rclass;
    let mut rdatas = Vec::with_capacity(records.len());
    for rec in records {
        ensure_same_rrtype(expected_type, rec.rtype)?;
        ensure_same_rrtype(expected_type, rec.rdata.record_type())?;
        if rec.rclass != rclass {
            return Err(DnssecError::InvalidRrset(format!(
                "mixed RRCLASS in RRset: {:?} vs {:?}",
                rclass, rec.rclass
            )));
        }
        rdatas.push(try_encode_canonical_rdata(&rec.rdata)?);
    }
    // RFC 4034 §6.3: sort lexicographically on canonical RDATA bytes and deduplicate.
    rdatas.sort();
    rdatas.dedup();
    Ok((rclass, rdatas))
}

/// Computes a fast deterministic hash of a canonical `RRset` for [`RrsigCacheKey`].
#[must_use]
pub fn canonical_rrset_hash(
    labels: u8,
    rclass: RecordClass,
    original_ttl: u32,
    sorted_rdatas: &[Vec<u8>],
) -> u64 {
    let mut hasher = FxHasher::default();
    labels.hash(&mut hasher);
    rclass.to_u16().hash(&mut hasher);
    original_ttl.hash(&mut hasher);
    sorted_rdatas.len().hash(&mut hasher);
    for rdata in sorted_rdatas {
        rdata.len().hash(&mut hasher);
        rdata.hash(&mut hasher);
    }
    hasher.finish()
}

/// Computes the `RFC 4034` §6.2 signature input buffer for an `RRset`:
/// `RRSIG_RDATA_without_sig || sorted(owner.canonical_wire() || type || class || original_ttl || rdata_len || canonical_rdata)`.
///
/// # Errors
///
/// Returns [`DnssecError::InvalidRrset`] if `sorted_rdatas` is empty or an `RDATA` length exceeds
/// `u16::MAX`.
pub fn build_rrset_signing_input(
    rrsig_prefix: &[u8],
    signed_owner: &DnsName,
    type_covered: RecordType,
    rclass: RecordClass,
    original_ttl: u32,
    sorted_rdatas: &[Vec<u8>],
) -> Result<Vec<u8>, DnssecError> {
    if sorted_rdatas.is_empty() {
        return Err(DnssecError::InvalidRrset(
            "RRset must not be empty".to_owned(),
        ));
    }
    let owner_wire = signed_owner.canonical_wire();
    let type_bytes = type_covered.to_u16().to_be_bytes();
    let class_bytes = rclass.to_u16().to_be_bytes();
    let ttl_bytes = original_ttl.to_be_bytes();

    let total_rdata_bytes: usize = sorted_rdatas
        .iter()
        .map(|r| owner_wire.len() + 10 + r.len())
        .sum();
    let mut out = Vec::with_capacity(rrsig_prefix.len() + total_rdata_bytes);
    out.extend_from_slice(rrsig_prefix);

    for rdata in sorted_rdatas {
        let rdlen = u16::try_from(rdata.len()).map_err(|_| {
            DnssecError::InvalidRrset(format!(
                "canonical RDATA length {} exceeds 65535",
                rdata.len()
            ))
        })?;
        out.extend_from_slice(&owner_wire);
        out.extend_from_slice(&type_bytes);
        out.extend_from_slice(&class_bytes);
        out.extend_from_slice(&ttl_bytes);
        out.extend_from_slice(&rdlen.to_be_bytes());
        out.extend_from_slice(rdata);
    }
    Ok(out)
}

/// Hashes a [`DnsName`] in canonical lowercase form for cache key construction.
#[must_use]
pub fn canonical_name_hash(name: &DnsName) -> u64 {
    let mut hasher = FxHasher::default();
    name.hash(&mut hasher);
    hasher.finish()
}

/// Per-zone online `ECDSAP256SHA256` `DNSSEC` signing state holding `KSK`, `ZSK`, and pre-signed
/// `DNSKEY` `RRset` metadata.
#[derive(Debug, Clone)]
pub struct ZoneSigningState {
    zone: DnsName,
    zone_hash: u64,
    ksk: DnssecKeyPair,
    ksk_dnskey: DnsKeyData,
    ksk_key_tag: u16,
    zsk: DnssecKeyPair,
    zsk_dnskey: DnsKeyData,
    zsk_key_tag: u16,
    additional_dnskeys: Vec<DnsKeyData>,
    dnskey_ttl: u32,
    pre_signed_dnskey_rrsig: RrsigData,
    pre_signed_slot: u32,
}

impl ZoneSigningState {
    /// Generates a fresh `KSK` (`flags = 257`) and `ZSK` (`flags = 256`) for `zone`, pre-signing
    /// the `DNSKEY` `RRset` at `now_unix`.
    ///
    /// # Errors
    ///
    /// Returns [`DnssecError`] if key generation or initial `DNSKEY` signing fails.
    pub fn generate(zone: &DnsName, dnskey_ttl: u32, now_unix: u32) -> Result<Self, DnssecError> {
        let ksk = DnssecKeyPair::generate()?;
        let zsk = DnssecKeyPair::generate()?;
        Self::from_keypairs(zone, ksk, zsk, dnskey_ttl, now_unix)
    }

    /// Builds a [`ZoneSigningState`] from existing `KSK` (`flags = 257`) and `ZSK` (`flags = 256`)
    /// [`DnssecKeyPair`]s, pre-signing the `DNSKEY` `RRset` at `now_unix`.
    ///
    /// # Errors
    ///
    /// Returns [`DnssecError`] if key conversion or initial `DNSKEY` signing fails.
    pub fn from_keypairs(
        zone: &DnsName,
        ksk: DnssecKeyPair,
        zsk: DnssecKeyPair,
        dnskey_ttl: u32,
        now_unix: u32,
    ) -> Result<Self, DnssecError> {
        Self::from_keypairs_with_standby(zone, ksk, zsk, Vec::new(), dnskey_ttl, now_unix)
    }

    /// Builds a [`ZoneSigningState`] with optional additional published `DNSKEY`s (e.g. standby
    /// or retiring keys during rollover), pre-signing the full `DNSKEY` `RRset` with the active
    /// `KSK`.
    ///
    /// # Errors
    ///
    /// Returns [`DnssecError`] if any key is invalid or signing fails.
    pub fn from_keypairs_with_standby(
        zone: &DnsName,
        ksk: DnssecKeyPair,
        zsk: DnssecKeyPair,
        additional_dnskeys: Vec<DnsKeyData>,
        dnskey_ttl: u32,
        now_unix: u32,
    ) -> Result<Self, DnssecError> {
        let canonical_zone = zone.to_canonical();
        let zone_hash = canonical_name_hash(&canonical_zone);
        let ksk_dnskey = ksk.to_dnskey(DNSKEY_FLAGS_KSK)?;
        let zsk_dnskey = zsk.to_dnskey(DNSKEY_FLAGS_ZSK)?;
        let ksk_key_tag = compute_key_tag(&dnskey_wire_rdata(&ksk_dnskey));
        let zsk_key_tag = compute_key_tag(&dnskey_wire_rdata(&zsk_dnskey));

        let mut state = Self {
            zone: canonical_zone,
            zone_hash,
            ksk,
            ksk_dnskey,
            ksk_key_tag,
            zsk,
            zsk_dnskey,
            zsk_key_tag,
            additional_dnskeys,
            dnskey_ttl,
            pre_signed_dnskey_rrsig: RrsigData {
                type_covered: RecordType::DNSKEY,
                algorithm: DNSSEC_ALG_ECDSAP256SHA256,
                labels: 0,
                original_ttl: dnskey_ttl,
                expiration: 0,
                inception: 0,
                key_tag: ksk_key_tag,
                signer_name: DnsName::root(),
                signature: Vec::new(),
            },
            pre_signed_slot: u32::MAX,
        };

        let (slot, inception, expiration) = compute_slot_window(
            now_unix,
            DEFAULT_SIG_SLOT_SECS,
            DEFAULT_INCEPTION_BACKDATE_SECS,
            DEFAULT_EXPIRATION_HORIZON_SECS,
        );
        state.pre_signed_dnskey_rrsig = state.sign_dnskey_rrset_window(inception, expiration)?;
        state.pre_signed_slot = slot;
        Ok(state)
    }

    /// Returns the canonical zone origin name.
    #[must_use]
    pub const fn zone(&self) -> &DnsName {
        &self.zone
    }

    /// Returns the active `KSK` key pair.
    #[must_use]
    pub const fn ksk(&self) -> &DnssecKeyPair {
        &self.ksk
    }

    /// Returns the active `ZSK` key pair.
    #[must_use]
    pub const fn zsk(&self) -> &DnssecKeyPair {
        &self.zsk
    }

    /// Returns the `KSK` [`DnsKeyData`] (`flags = 257`).
    #[must_use]
    pub const fn ksk_dnskey(&self) -> &DnsKeyData {
        &self.ksk_dnskey
    }

    /// Returns the `ZSK` [`DnsKeyData`] (`flags = 256`).
    #[must_use]
    pub const fn zsk_dnskey(&self) -> &DnsKeyData {
        &self.zsk_dnskey
    }

    /// Returns the `KSK` key tag (`RFC 4034` Appendix B).
    #[must_use]
    pub const fn ksk_key_tag(&self) -> u16 {
        self.ksk_key_tag
    }

    /// Returns the `ZSK` key tag (`RFC 4034` Appendix B).
    #[must_use]
    pub const fn zsk_key_tag(&self) -> u16 {
        self.zsk_key_tag
    }

    /// Returns the configured `DNSKEY` `RRset` `TTL`.
    #[must_use]
    pub const fn dnskey_ttl(&self) -> u32 {
        self.dnskey_ttl
    }

    /// Computes the `RFC 4509` `DS` (`SHA-256`, Digest Type `2`) record for this zone's `KSK`.
    #[must_use]
    pub fn ds_data(&self) -> DsData {
        compute_ds_data(&self.zone, &self.ksk_dnskey)
    }

    /// Returns all `DNSKEY` [`DnsRecord`]s published at the zone apex (`[KSK, ZSK, ...]`).
    #[must_use]
    pub fn dnskey_records(&self) -> Vec<DnsRecord> {
        let mut out = Vec::with_capacity(2 + self.additional_dnskeys.len());
        out.push(DnsRecord::new(
            self.zone.clone(),
            self.dnskey_ttl,
            RData::DNSKEY(self.ksk_dnskey.clone()),
        ));
        out.push(DnsRecord::new(
            self.zone.clone(),
            self.dnskey_ttl,
            RData::DNSKEY(self.zsk_dnskey.clone()),
        ));
        for extra in &self.additional_dnskeys {
            out.push(DnsRecord::new(
                self.zone.clone(),
                self.dnskey_ttl,
                RData::DNSKEY(extra.clone()),
            ));
        }
        out
    }

    /// Returns the pre-signed `KSK` [`RrsigData`] for the zone `DNSKEY` `RRset`.
    ///
    /// If `now_unix` falls inside the same slot as construction (or the pre-signed signature is
    /// still comfortably valid at `now_unix`), returns the pre-signed `RRSIG` directly without
    /// signing; otherwise signs a fresh `RRSIG(DNSKEY)` for `now_unix`'s time slot (consulting
    /// `cache` if provided).
    ///
    /// # Errors
    ///
    /// Returns [`DnssecError`] if re-signing is needed and fails.
    pub fn dnskey_rrsig(
        &self,
        now_unix: u32,
        cache: Option<&ShardedRrsigCache>,
    ) -> Result<RrsigData, DnssecError> {
        let (slot, inception, expiration) = match cache {
            Some(c) => c.slot_window(now_unix),
            None => compute_slot_window(
                now_unix,
                DEFAULT_SIG_SLOT_SECS,
                DEFAULT_INCEPTION_BACKDATE_SECS,
                DEFAULT_EXPIRATION_HORIZON_SECS,
            ),
        };
        if slot == self.pre_signed_slot
            && cache.is_none_or(|c| c.slot_secs() == DEFAULT_SIG_SLOT_SECS)
        {
            return Ok(self.pre_signed_dnskey_rrsig.clone());
        }
        let records = self.dnskey_records();
        self.sign_with_key(
            &self.ksk,
            self.ksk_key_tag,
            &self.zone,
            &records,
            self.dnskey_ttl,
            now_unix,
            slot,
            inception,
            expiration,
            cache,
        )
    }

    /// Returns the full `DNSKEY` `RRset` plus its `KSK`-signed `RRSIG` [`DnsRecord`].
    ///
    /// # Errors
    ///
    /// Returns [`DnssecError`] if `DNSKEY` signing fails.
    pub fn dnskey_response_records(
        &self,
        now_unix: u32,
        cache: Option<&ShardedRrsigCache>,
    ) -> Result<(Vec<DnsRecord>, DnsRecord), DnssecError> {
        let keys = self.dnskey_records();
        let rrsig = self.dnskey_rrsig(now_unix, cache)?;
        let rrsig_rec = DnsRecord::new(self.zone.clone(), self.dnskey_ttl, RData::RRSIG(rrsig));
        Ok((keys, rrsig_rec))
    }

    /// Signs an authoritative `RRset` using the active `ZSK`, hitting `cache` when available.
    ///
    /// `signed_owner` MUST be the authoritative owner name in the zone (for wildcard expansions
    /// such as `*.example.com.`, pass `*.example.com.` as `signed_owner` so `RRSIG.labels` and the
    /// signed canonical owner name adhere to `RFC 4034` §3.1.3 & §6.2).
    ///
    /// # Errors
    ///
    /// Returns [`DnssecError`] if `records` is empty, heterogeneous, or signing fails.
    pub fn sign_rrset(
        &self,
        signed_owner: &DnsName,
        records: &[DnsRecord],
        original_ttl: u32,
        now_unix: u32,
        cache: Option<&ShardedRrsigCache>,
    ) -> Result<RrsigData, DnssecError> {
        let (slot, inception, expiration) = match cache {
            Some(c) => c.slot_window(now_unix),
            None => compute_slot_window(
                now_unix,
                DEFAULT_SIG_SLOT_SECS,
                DEFAULT_INCEPTION_BACKDATE_SECS,
                DEFAULT_EXPIRATION_HORIZON_SECS,
            ),
        };
        self.sign_with_key(
            &self.zsk,
            self.zsk_key_tag,
            signed_owner,
            records,
            original_ttl,
            now_unix,
            slot,
            inception,
            expiration,
            cache,
        )
    }

    /// Signs an authoritative `RRset` with the active `ZSK` and wraps the result in a
    /// [`DnsRecord`] owned by `response_owner` (which equals `qname` even for wildcard responses).
    ///
    /// # Errors
    ///
    /// Returns [`DnssecError`] if `records` is invalid or signing fails.
    pub fn sign_rrset_record(
        &self,
        response_owner: &DnsName,
        signed_owner: &DnsName,
        records: &[DnsRecord],
        original_ttl: u32,
        now_unix: u32,
        cache: Option<&ShardedRrsigCache>,
    ) -> Result<DnsRecord, DnssecError> {
        let rrsig = self.sign_rrset(signed_owner, records, original_ttl, now_unix, cache)?;
        Ok(DnsRecord::new(
            response_owner.clone(),
            original_ttl,
            RData::RRSIG(rrsig),
        ))
    }

    /// Signs a single `NSEC` record (`owner` + [`NsecData`]) with the active `ZSK`, returning both
    /// the `NSEC` [`DnsRecord`] and its `RRSIG(NSEC)` [`DnsRecord`].
    ///
    /// # Errors
    ///
    /// Returns [`DnssecError`] if signing fails.
    pub fn sign_nsec_record(
        &self,
        owner: &DnsName,
        ttl: u32,
        nsec: NsecData,
        now_unix: u32,
        cache: Option<&ShardedRrsigCache>,
    ) -> Result<(DnsRecord, DnsRecord), DnssecError> {
        let canonical_owner = owner.to_canonical();
        let nsec_rec = DnsRecord::new(canonical_owner.clone(), ttl, RData::NSEC(nsec));
        let rrsig_rec = self.sign_rrset_record(
            &canonical_owner,
            &canonical_owner,
            std::slice::from_ref(&nsec_rec),
            ttl,
            now_unix,
            cache,
        )?;
        Ok((nsec_rec, rrsig_rec))
    }

    fn sign_dnskey_rrset_window(
        &self,
        inception: u32,
        expiration: u32,
    ) -> Result<RrsigData, DnssecError> {
        let records = self.dnskey_records();
        let labels = compute_rrsig_labels(&self.zone);
        let (rclass, sorted_rdatas) = canonical_sorted_rdatas(RecordType::DNSKEY, &records)?;
        let mut rrsig = RrsigData {
            type_covered: RecordType::DNSKEY,
            algorithm: DNSSEC_ALG_ECDSAP256SHA256,
            labels,
            original_ttl: self.dnskey_ttl,
            expiration,
            inception,
            key_tag: self.ksk_key_tag,
            signer_name: self.zone.clone(),
            signature: Vec::new(),
        };
        let prefix = rrsig.signing_prefix_wire();
        let signing_input = build_rrset_signing_input(
            &prefix,
            &self.zone,
            RecordType::DNSKEY,
            rclass,
            self.dnskey_ttl,
            &sorted_rdatas,
        )?;
        rrsig.signature = self.ksk.sign(&signing_input)?;
        Ok(rrsig)
    }

    #[allow(clippy::too_many_arguments)]
    fn sign_with_key(
        &self,
        key: &DnssecKeyPair,
        key_tag: u16,
        signed_owner: &DnsName,
        records: &[DnsRecord],
        original_ttl: u32,
        _now_unix: u32,
        time_slot: u32,
        inception: u32,
        expiration: u32,
        cache: Option<&ShardedRrsigCache>,
    ) -> Result<RrsigData, DnssecError> {
        if records.is_empty() {
            return Err(DnssecError::InvalidRrset(
                "RRset must not be empty".to_owned(),
            ));
        }
        let canonical_owner = signed_owner.to_canonical();
        if !canonical_owner.is_subdomain_of(&self.zone) {
            return Err(DnssecError::SignerMismatch {
                signer: self.zone.to_string(),
                owner: canonical_owner.to_string(),
            });
        }
        let type_covered = records[0].rtype;
        let labels = compute_rrsig_labels(&canonical_owner);
        let (rclass, sorted_rdatas) = canonical_sorted_rdatas(type_covered, records)?;

        let cache_key = cache.map(|_| RrsigCacheKey {
            zone_hash: self.zone_hash,
            qname_hash: canonical_name_hash(&canonical_owner),
            rtype: type_covered.to_u16(),
            key_tag,
            time_slot,
            rrset_canonical_hash: canonical_rrset_hash(
                labels,
                rclass,
                original_ttl,
                &sorted_rdatas,
            ),
        });

        if let (Some(c), Some(k)) = (cache, cache_key.as_ref())
            && let Some(hit) = c.get(k)
        {
            return Ok(hit);
        }

        let mut rrsig = RrsigData {
            type_covered,
            algorithm: DNSSEC_ALG_ECDSAP256SHA256,
            labels,
            original_ttl,
            expiration,
            inception,
            key_tag,
            signer_name: self.zone.clone(),
            signature: Vec::new(),
        };
        let prefix = rrsig.signing_prefix_wire();
        let signing_input = build_rrset_signing_input(
            &prefix,
            &canonical_owner,
            type_covered,
            rclass,
            original_ttl,
            &sorted_rdatas,
        )?;
        rrsig.signature = key.sign(&signing_input)?;

        if let (Some(c), Some(k)) = (cache, cache_key) {
            c.insert(k, rrsig.clone());
        }
        Ok(rrsig)
    }
}
