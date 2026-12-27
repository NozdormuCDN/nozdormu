//! `RFC 4470` §3.1 online white-lie `NSEC` synthesis (`NODATA` and `NXDOMAIN` with wildcard
//! non-existence proof).

use nozdormu_dns_wire::{
    DnsName, DnsRecord, MAX_LABEL_LEN, MAX_NAME_WIRE_LEN, NsecData, RecordType,
};

use crate::cache::ShardedRrsigCache;
use crate::error::DnssecError;
use crate::signing::ZoneSigningState;
use crate::verify::nsec_covers_name;

/// Signed `NSEC` denial-of-existence records ready for the DNS Authority section.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NsecDenialProof {
    /// Synthesized `NSEC` + `RRSIG(NSEC)` record pairs in emission order.
    pub records: Vec<DnsRecord>,
}

/// Computes the `RFC 4470` minimal canonical epsilon successor of `name` (`\x00.<name>`).
///
/// Falls back to [`canonical_successor`] if prepending a `1`-byte `\x00` label would exceed
/// `255` wire octets.
///
/// # Errors
///
/// Returns [`DnssecError::InvalidNameBoundary`] if no greater non-wrapping name exists.
pub fn canonical_epsilon_successor(name: &DnsName) -> Result<DnsName, DnssecError> {
    let canonical = name.to_canonical();
    if let Ok(next) = canonical.prepend_label(&[0x00]) {
        return Ok(next);
    }
    canonical_successor(&canonical)
}

/// Computes the `RFC 4470` minimal canonical epsilon successor of `name` (`\x00.<name>`) bounded
/// within `zone`.
///
/// Falls back to [`canonical_successor_in_zone`] if prepending a `1`-byte `\x00` label would
/// exceed `255` wire octets, wrapping around to `zone` if `name` is maximal inside `zone`.
///
/// # Errors
///
/// Returns [`DnssecError::SignerMismatch`] if `name` is not inside `zone`, or
/// [`DnssecError::InvalidNameBoundary`] if a subdomain label cannot be constructed.
pub fn canonical_epsilon_successor_in_zone(
    zone: &DnsName,
    name: &DnsName,
) -> Result<DnsName, DnssecError> {
    let canonical_zone = zone.to_canonical();
    let canonical_name = name.to_canonical();
    if !canonical_name.is_subdomain_of(&canonical_zone) {
        return Err(DnssecError::SignerMismatch {
            signer: canonical_zone.to_string(),
            owner: canonical_name.to_string(),
        });
    }
    if let Ok(next) = canonical_name.prepend_label(&[0x00]) {
        return Ok(next);
    }
    canonical_successor_in_zone(&canonical_zone, &canonical_name)
}

/// Computes an `RFC 4470` §3.1 canonical predecessor `owner < name` in `RFC 4034` §6.1 order
/// while avoiding collisions with ordinary zone hostnames via `0xFF` label padding.
///
/// # Errors
///
/// Returns [`DnssecError::InvalidNameBoundary`] if `name` is the root domain `"."` (which has
/// no strictly smaller non-wrapping DNS name).
pub fn canonical_predecessor(name: &DnsName) -> Result<DnsName, DnssecError> {
    let canonical = name.to_canonical();
    if canonical.is_root() {
        return Err(DnssecError::InvalidNameBoundary(
            "root domain '.' has no strictly smaller DNS name".to_owned(),
        ));
    }

    let parent = canonical
        .parent()
        .ok_or_else(|| DnssecError::InvalidNameBoundary("missing parent label".to_owned()))?;
    let leftmost = canonical
        .labels()
        .next()
        .ok_or_else(|| DnssecError::InvalidNameBoundary("missing leftmost label".to_owned()))?;

    // Single-octet zero label `\x00.<parent>` has immediate canonical predecessor `<parent>`.
    if leftmost == [0x00] {
        return Ok(parent);
    }

    let Some(&last) = leftmost.last() else {
        return Err(DnssecError::InvalidNameBoundary("empty label".to_owned()));
    };

    if last == 0x00 {
        // Removing trailing 0x00 produces a strict prefix label `< leftmost`.
        return parent
            .prepend_label(&leftmost[..leftmost.len() - 1])
            .map_err(DnssecError::from);
    }

    let prev_b = prev_canonical_byte(last).ok_or_else(|| {
        DnssecError::InvalidNameBoundary("cannot decrement canonical octet".to_owned())
    })?;

    // Maximum leftmost label length that still fits with `parent` inside 255 wire bytes.
    let available = MAX_NAME_WIRE_LEN.saturating_sub(1 + parent.as_wire().len());
    let target_len = MAX_LABEL_LEN.min(available).max(leftmost.len());

    let mut label = Vec::with_capacity(target_len);
    label.extend_from_slice(&leftmost[..leftmost.len() - 1]);
    label.push(prev_b);
    label.resize(target_len, 0xFF);

    parent.prepend_label(&label).map_err(DnssecError::from)
}

/// Computes an `RFC 4470` §3.1 canonical predecessor `owner < name` guaranteed to remain inside
/// `zone`.
///
/// # Errors
///
/// Returns [`DnssecError::SignerMismatch`] if `name` is outside `zone`, or
/// [`DnssecError::InvalidNameBoundary`] if `name == zone` (the zone apex has no strictly smaller
/// name inside `zone`).
pub fn canonical_predecessor_in_zone(
    zone: &DnsName,
    name: &DnsName,
) -> Result<DnsName, DnssecError> {
    let canonical_zone = zone.to_canonical();
    let canonical_name = name.to_canonical();
    if !canonical_name.is_subdomain_of(&canonical_zone) {
        return Err(DnssecError::SignerMismatch {
            signer: canonical_zone.to_string(),
            owner: canonical_name.to_string(),
        });
    }
    if canonical_name == canonical_zone {
        return Err(DnssecError::InvalidNameBoundary(format!(
            "zone apex {canonical_zone} has no strictly smaller name inside zone"
        )));
    }
    canonical_predecessor(&canonical_name)
}

/// Computes an `RFC 4470` §3.1 canonical successor `next > name` in `RFC 4034` §6.1 order.
///
/// For any name of wire length `<= 253` bytes, returns `\x00.<name>` (the exact immediate
/// successor in DNS canonical order). For `254`- or `255`-byte names, increments the leftmost
/// label (or walks up to the parent) within the `255`-byte wire limit.
///
/// # Errors
///
/// Returns [`DnssecError::InvalidNameBoundary`] if `name` is the maximal `255`-byte `0xFF`
/// domain name and cannot be incremented without wrapping to root.
pub fn canonical_successor(name: &DnsName) -> Result<DnsName, DnssecError> {
    let canonical = name.to_canonical();
    if let Ok(next) = canonical.prepend_label(&[0x00]) {
        return Ok(next);
    }

    // `canonical` is 254 or 255 wire bytes: increment the first label from left to right that can
    // accept `0x00` or an incremented octet within the 255-byte wire limit.
    let orig_labels: Vec<Vec<u8>> = canonical.labels().map(<[u8]>::to_vec).collect();
    if let Some(next) = increment_labels_bounded(&orig_labels, orig_labels.len())? {
        return Ok(next);
    }

    Err(DnssecError::InvalidNameBoundary(format!(
        "domain name {canonical} has no non-wrapping canonical successor"
    )))
}

/// Computes an `RFC 4470` §3.1 canonical successor for `name` strictly bounded inside `zone`.
///
/// For any `name` with wire length `<= 253` bytes, returns `\x00.<name>`. For `254`- or
/// `255`-byte names, only subdomain labels above `zone` may be incremented; `zone`'s own origin
/// labels are never mutated. If `name` is already the lexicographically maximal name inside
/// `zone` (e.g. a `255`-byte subdomain filled with `0xFF`), wraps around to `zone` per
/// `RFC 4034` §4.1.1.
///
/// # Errors
///
/// Returns [`DnssecError::SignerMismatch`] if `name` is outside `zone`, or
/// [`DnssecError::InvalidNameBoundary`] if label construction fails.
pub fn canonical_successor_in_zone(zone: &DnsName, name: &DnsName) -> Result<DnsName, DnssecError> {
    let canonical_zone = zone.to_canonical();
    let canonical_name = name.to_canonical();
    if !canonical_name.is_subdomain_of(&canonical_zone) {
        return Err(DnssecError::SignerMismatch {
            signer: canonical_zone.to_string(),
            owner: canonical_name.to_string(),
        });
    }
    if let Ok(next) = canonical_name.prepend_label(&[0x00]) {
        return Ok(next);
    }

    let orig_labels: Vec<Vec<u8>> = canonical_name.labels().map(<[u8]>::to_vec).collect();
    let zone_label_count = usize::from(canonical_zone.labels_count_without_root());
    let sub_label_count = orig_labels.len().saturating_sub(zone_label_count);

    if let Some(next) = increment_labels_bounded(&orig_labels, sub_label_count)? {
        return Ok(next);
    }

    // All subdomain labels are maximal (or `name == zone` at 254/255B): wrap around to `zone`
    // apex per RFC 4034 §4.1.1.
    Ok(canonical_zone)
}

fn increment_labels_bounded(
    orig_labels: &[Vec<u8>],
    mutable_prefix_len: usize,
) -> Result<Option<DnsName>, DnssecError> {
    for idx in 0..mutable_prefix_len {
        let mut label = orig_labels[idx].clone();
        let suffix = &orig_labels[idx + 1..];
        let suffix_wire_len: usize = suffix.iter().map(|l| 1 + l.len()).sum::<usize>() + 1;
        let max_len = MAX_LABEL_LEN.min(MAX_NAME_WIRE_LEN.saturating_sub(1 + suffix_wire_len));
        if label.len() < max_len {
            label.push(0x00);
            let mut full: Vec<&[u8]> = Vec::with_capacity(1 + suffix.len());
            full.push(&label);
            for rest in suffix {
                full.push(rest);
            }
            return DnsName::from_labels(full)
                .map(Some)
                .map_err(DnssecError::from);
        }
        if let Some(pos) = label.iter().rposition(|&b| b < 0xFF) {
            let next_b = next_canonical_byte(label[pos]).ok_or_else(|| {
                DnssecError::InvalidNameBoundary("cannot increment canonical octet".to_owned())
            })?;
            label[pos] = next_b;
            label.truncate(pos + 1);
            let mut full: Vec<&[u8]> = Vec::with_capacity(1 + suffix.len());
            full.push(&label);
            for rest in suffix {
                full.push(rest);
            }
            return DnsName::from_labels(full)
                .map(Some)
                .map_err(DnssecError::from);
        }
    }
    Ok(None)
}

/// Builds a signed `RFC 4470` white-lie `NODATA` `NSEC` proof for `qname`.
///
/// Sets `owner = qname`, `next = canonical_epsilon_successor(qname)`, and
/// `types = existing_types ∪ [RRSIG, NSEC]`, signed with the zone's active `ZSK`.
///
/// # Errors
///
/// Returns [`DnssecError`] if `qname` is outside `zone_state.zone()`, boundary calculation fails,
/// or `RRSIG` signing fails.
pub fn build_nodata_nsec(
    zone_state: &ZoneSigningState,
    qname: &DnsName,
    existing_types: &[RecordType],
    ttl: u32,
    now_unix: u32,
    cache: Option<&ShardedRrsigCache>,
) -> Result<NsecDenialProof, DnssecError> {
    let owner = qname.to_canonical();
    if !owner.is_subdomain_of(zone_state.zone()) {
        return Err(DnssecError::SignerMismatch {
            signer: zone_state.zone().to_string(),
            owner: owner.to_string(),
        });
    }
    let next = canonical_epsilon_successor_in_zone(zone_state.zone(), &owner)?;
    let mut types = existing_types.to_vec();
    if !types.contains(&RecordType::RRSIG) {
        types.push(RecordType::RRSIG);
    }
    if !types.contains(&RecordType::NSEC) {
        types.push(RecordType::NSEC);
    }

    let nsec = NsecData {
        next_domain_name: next,
        types,
    };
    let (nsec_rec, rrsig_rec) = zone_state.sign_nsec_record(&owner, ttl, nsec, now_unix, cache)?;
    Ok(NsecDenialProof {
        records: vec![nsec_rec, rrsig_rec],
    })
}

/// Builds a signed `RFC 4470` §3.1 white-lie `NXDOMAIN` `NSEC` proof for `qname`.
///
/// Generates:
/// 1. A minimally covering `NSEC` for `qname` (`canonical_predecessor(qname) ->
///    canonical_successor(qname)`, bitmap `[RRSIG, NSEC]`) and its `RRSIG(NSEC)`.
/// 2. Unless `has_wildcard` is `true` or the first `NSEC` already covers `*.<closest_encloser>`,
///    an additional minimally covering `NSEC` for `*.<closest_encloser>` and its `RRSIG(NSEC)`
///    to satisfy `RFC 4035` §5.4 wildcard non-existence verification.
///
/// # Errors
///
/// Returns [`DnssecError`] if `qname` or `closest_encloser` is outside `zone_state.zone()`,
/// neighbor computation fails, or `RRSIG` signing fails.
pub fn build_nxdomain_nsec(
    zone_state: &ZoneSigningState,
    qname: &DnsName,
    closest_encloser: &DnsName,
    has_wildcard: bool,
    ttl: u32,
    now_unix: u32,
    cache: Option<&ShardedRrsigCache>,
) -> Result<NsecDenialProof, DnssecError> {
    let canonical_qname = qname.to_canonical();
    let canonical_ce = closest_encloser.to_canonical();
    if !canonical_qname.is_subdomain_of(zone_state.zone()) {
        return Err(DnssecError::SignerMismatch {
            signer: zone_state.zone().to_string(),
            owner: canonical_qname.to_string(),
        });
    }
    if !canonical_ce.is_subdomain_of(zone_state.zone()) {
        return Err(DnssecError::SignerMismatch {
            signer: zone_state.zone().to_string(),
            owner: canonical_ce.to_string(),
        });
    }

    let q_owner = canonical_predecessor_in_zone(zone_state.zone(), &canonical_qname)?;
    let q_next = canonical_successor_in_zone(zone_state.zone(), &canonical_qname)?;
    let base_types = vec![RecordType::RRSIG, RecordType::NSEC];
    let (q_nsec_rec, q_rrsig_rec) = zone_state.sign_nsec_record(
        &q_owner,
        ttl,
        NsecData {
            next_domain_name: q_next.clone(),
            types: base_types.clone(),
        },
        now_unix,
        cache,
    )?;

    let mut records = vec![q_nsec_rec, q_rrsig_rec];

    if !has_wildcard {
        let wildcard_name = canonical_ce.prepend_label(b"*")?;
        let already_covered =
            nsec_covers_name(zone_state.zone(), &q_owner, &q_next, &wildcard_name);
        if !already_covered {
            let w_owner = canonical_predecessor_in_zone(zone_state.zone(), &wildcard_name)?;
            let w_next = canonical_successor_in_zone(zone_state.zone(), &wildcard_name)?;
            let (w_nsec_rec, w_rrsig_rec) = zone_state.sign_nsec_record(
                &w_owner,
                ttl,
                NsecData {
                    next_domain_name: w_next,
                    types: base_types,
                },
                now_unix,
                cache,
            )?;
            records.push(w_nsec_rec);
            records.push(w_rrsig_rec);
        }
    }

    Ok(NsecDenialProof { records })
}

/// Returns the immediately preceding canonical byte in `RFC 4034` §6.1 order (`A..=Z` fold to
/// `a..=z`, so `0x5B` (`'['`) is immediately preceded by `0x40` (`'@'`), skipping `0x41..=0x5A`).
const fn prev_canonical_byte(b: u8) -> Option<u8> {
    let c = b.to_ascii_lowercase();
    match c {
        0x00 => None,
        0x5B => Some(0x40),
        other => Some(other - 1),
    }
}

/// Returns the immediately following canonical byte in `RFC 4034` §6.1 order (`0x40` (`'@'`),
/// skipping `0x41..=0x5A`, is immediately followed by `0x5B` (`'['`)).
const fn next_canonical_byte(b: u8) -> Option<u8> {
    let c = b.to_ascii_lowercase();
    match c {
        0xFF => None,
        0x40 => Some(0x5B),
        other => Some(other + 1),
    }
}
