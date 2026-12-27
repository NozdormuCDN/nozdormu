//! Independent cryptographic `DNSSEC` verification helpers (`DS`, `RRSIG`, and `NSEC` denial).

use aws_lc_rs::constant_time::verify_slices_are_equal;
use aws_lc_rs::signature::{ECDSA_P256_SHA256_FIXED, UnparsedPublicKey};
use nozdormu_dns_wire::{
    DnsKeyData, DnsName, DnsRecord, DsData, NsecData, RData, RecordType, RrsigData,
};

use crate::error::DnssecError;
use crate::key::{
    DNSKEY_PROTOCOL, DNSSEC_ALG_ECDSAP256SHA256, DS_DIGEST_SHA256, ECDSA_P256_PUBLIC_KEY_LEN,
    compute_ds_sha256, compute_key_tag, dnskey_wire_rdata,
};
use crate::signing::{build_rrset_signing_input, canonical_sorted_rdatas};

/// `DNSKEY` Zone Key flag bit (`RFC 4034` §2.1.1, bit 7 = `0x0100`).
const DNSKEY_FLAG_ZONE_KEY: u16 = 0x0100;

/// `DNSKEY` Revoke flag bit (`RFC 5011` §2.1, bit 8 = `0x0080`).
const DNSKEY_FLAG_REVOKE: u16 = 0x0080;

/// Expected `ECDSA_P256_SHA256_FIXED` signature byte length (`R || S`).
const ECDSA_P256_SIG_LEN: usize = 64;

/// Denial-of-existence scenario being verified against authority `NSEC` records.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DenialProofKind {
    /// Positive owner exists, but requested `RRTYPE` (`qtype`) does not exist (`RCODE = NoError`).
    NoData {
        /// Queried record type that must be absent from the `NSEC` type bitmap.
        qtype: RecordType,
    },
    /// Neither `qname` nor a matching wildcard exists (`RCODE = NxDomain`).
    NxDomain {
        /// Optional `closest_encloser` whose wildcard `*.<closest_encloser>` must also be proven
        /// non-existent per `RFC 4035` §5.4.
        closest_encloser: Option<DnsName>,
    },
}

/// Verifies a Delegation Signer (`DS`, `RFC 4509` Digest Type `2`) record against a candidate
/// `DNSKEY` at `zone`.
///
/// # Errors
///
/// Returns [`DnssecError::InvalidDnsKey`] or [`DnssecError::DsMismatch`] if any parameter, key
/// tag, or `SHA-256` digest fails verification.
pub fn verify_ds_against_dnskey(
    zone: &DnsName,
    ds: &DsData,
    dnskey: &DnsKeyData,
) -> Result<(), DnssecError> {
    if dnskey.protocol != DNSKEY_PROTOCOL {
        return Err(DnssecError::InvalidDnsKey(format!(
            "unsupported DNSKEY protocol {} (expected {DNSKEY_PROTOCOL})",
            dnskey.protocol
        )));
    }
    if dnskey.algorithm != DNSSEC_ALG_ECDSAP256SHA256 {
        return Err(DnssecError::InvalidDnsKey(format!(
            "unsupported DNSKEY algorithm {} (expected {DNSSEC_ALG_ECDSAP256SHA256})",
            dnskey.algorithm
        )));
    }
    if (dnskey.flags & DNSKEY_FLAG_ZONE_KEY) == 0 {
        return Err(DnssecError::InvalidDnsKey(
            "DNSKEY missing Zone Key flag (0x0100)".to_owned(),
        ));
    }
    if ds.algorithm != DNSSEC_ALG_ECDSAP256SHA256 {
        return Err(DnssecError::DsMismatch(format!(
            "DS algorithm {} does not match ECDSAP256SHA256 ({DNSSEC_ALG_ECDSAP256SHA256})",
            ds.algorithm
        )));
    }
    if ds.digest_type != DS_DIGEST_SHA256 {
        return Err(DnssecError::DsMismatch(format!(
            "unsupported DS digest_type {} (expected {DS_DIGEST_SHA256})",
            ds.digest_type
        )));
    }
    if ds.digest.len() != 32 {
        return Err(DnssecError::DsMismatch(format!(
            "invalid SHA-256 DS digest length {} (expected 32)",
            ds.digest.len()
        )));
    }

    let wire = dnskey_wire_rdata(dnskey);
    let actual_tag = compute_key_tag(&wire);
    if ds.key_tag != actual_tag {
        return Err(DnssecError::DsMismatch(format!(
            "DS key_tag {} does not match DNSKEY key_tag {actual_tag}",
            ds.key_tag
        )));
    }

    let expected_digest = compute_ds_sha256(zone, &wire);
    verify_slices_are_equal(&ds.digest, &expected_digest)
        .map_err(|_| DnssecError::DsMismatch("SHA-256 DS digest mismatch".to_owned()))
}

/// Verifies an `RRSIG` (`ECDSAP256SHA256`) over `rrset_records` at `rrset_owner` against `dnskey`
/// at Unix timestamp `now_unix`.
///
/// Supports both exact-name signatures and `RFC 4034` §3.1.3 / `RFC 4035` §5.3.2 wildcard
/// synthesis (where `rrsig.labels < rrset_owner.labels_count_without_root()` reconstructs
/// `*.<suffix>`).
///
/// # Errors
///
/// Returns [`DnssecError`] on invalid `DNSKEY`, key-tag/algorithm/signer/labels mismatch,
/// expired or premature timestamp, malformed `RRset`, or invalid `ECDSA` signature.
pub fn verify_rrsig_with_dnskey(
    rrset_owner: &DnsName,
    rrsig: &RrsigData,
    rrset_records: &[DnsRecord],
    dnskey: &DnsKeyData,
    now_unix: u32,
) -> Result<(), DnssecError> {
    validate_dnskey_for_signing(dnskey)?;
    if rrsig.algorithm != DNSSEC_ALG_ECDSAP256SHA256 {
        return Err(DnssecError::KeyMismatch(format!(
            "unsupported RRSIG algorithm {} (expected {DNSSEC_ALG_ECDSAP256SHA256})",
            rrsig.algorithm
        )));
    }

    let dnskey_tag = compute_key_tag(&dnskey_wire_rdata(dnskey));
    if rrsig.key_tag != dnskey_tag {
        return Err(DnssecError::KeyMismatch(format!(
            "RRSIG key_tag {} does not match DNSKEY key_tag {dnskey_tag}",
            rrsig.key_tag
        )));
    }

    if !rrset_owner.is_subdomain_of(&rrsig.signer_name) {
        return Err(DnssecError::SignerMismatch {
            signer: rrsig.signer_name.to_string(),
            owner: rrset_owner.to_string(),
        });
    }

    verify_rrsig_timestamps(rrsig.inception, rrsig.expiration, now_unix)?;

    if rrset_records.is_empty() {
        return Err(DnssecError::InvalidRrset(
            "RRset must not be empty".to_owned(),
        ));
    }
    for rec in rrset_records {
        if rec.name != *rrset_owner {
            return Err(DnssecError::InvalidRrset(format!(
                "RR owner {} does not match expected RRset owner {}",
                rec.name, rrset_owner
            )));
        }
    }

    let signed_owner = reconstruct_signed_owner(rrset_owner, rrsig.labels)?;
    if !signed_owner.is_subdomain_of(&rrsig.signer_name) {
        return Err(DnssecError::SignerMismatch {
            signer: rrsig.signer_name.to_string(),
            owner: signed_owner.to_string(),
        });
    }

    let (rclass, sorted_rdatas) = canonical_sorted_rdatas(rrsig.type_covered, rrset_records)?;
    let prefix = rrsig.signing_prefix_wire();
    let signed_data = build_rrset_signing_input(
        &prefix,
        &signed_owner,
        rrsig.type_covered,
        rclass,
        rrsig.original_ttl,
        &sorted_rdatas,
    )?;

    if rrsig.signature.len() != ECDSA_P256_SIG_LEN {
        return Err(DnssecError::SignatureInvalid);
    }

    let mut sec1_pk = [0u8; 65];
    sec1_pk[0] = 0x04;
    sec1_pk[1..].copy_from_slice(&dnskey.public_key);

    let public_key = UnparsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, &sec1_pk);
    public_key
        .verify(&signed_data, &rrsig.signature)
        .map_err(|_| DnssecError::SignatureInvalid)
}

/// Returns `true` if an `NSEC` interval `(owner, next)` inside `zone` strictly covers `target`
/// (`owner < target < next`, or wraparound when `next == zone` and `target > owner`).
#[must_use]
pub fn nsec_covers_name(zone: &DnsName, owner: &DnsName, next: &DnsName, target: &DnsName) -> bool {
    if !owner.is_subdomain_of(zone) || !next.is_subdomain_of(zone) || !target.is_subdomain_of(zone)
    {
        return false;
    }
    match owner.cmp(next) {
        std::cmp::Ordering::Less => owner < target && target < next,
        std::cmp::Ordering::Greater => next == zone && target > owner,
        std::cmp::Ordering::Equal => owner == zone && target > owner,
    }
}

/// Verifies `NSEC` denial-of-existence coverage against `nsec_records` (`RFC 4035` §5.4).
///
/// For [`DenialProofKind::NoData`], checks that an `NSEC` record has `owner == qname`, valid
/// canonical next-domain ordering, and neither `qtype` nor `CNAME` (when `qtype != CNAME`) in its
/// type bitmap.
///
/// For [`DenialProofKind::NxDomain`], checks that an `NSEC` record strictly covers `qname`
/// (`owner < qname < next`), and if `closest_encloser` is `Some(ce)`, also checks that an `NSEC`
/// record covers the wildcard `*.<ce>`.
///
/// # Errors
///
/// Returns [`DnssecError::DenialProofFailed`] if the `NSEC` records do not establish the required
/// denial proof.
pub fn verify_nsec_denial(
    zone: &DnsName,
    qname: &DnsName,
    proof_kind: &DenialProofKind,
    nsec_records: &[DnsRecord],
) -> Result<(), DnssecError> {
    let nsecs: Vec<(&DnsName, &NsecData)> = nsec_records
        .iter()
        .filter_map(|rec| match &rec.rdata {
            RData::NSEC(nsec) => Some((&rec.name, nsec)),
            _ => None,
        })
        .collect();

    if nsecs.is_empty() {
        return Err(DnssecError::DenialProofFailed(
            "no NSEC records provided".to_owned(),
        ));
    }

    match proof_kind {
        DenialProofKind::NoData { qtype } => {
            let matched = nsecs.into_iter().find(|(owner, nsec)| {
                *owner == qname
                    && owner.is_subdomain_of(zone)
                    && nsec.next_domain_name.is_subdomain_of(zone)
                    && (*owner < &nsec.next_domain_name || &nsec.next_domain_name == zone)
            });
            let Some((_, nsec)) = matched else {
                return Err(DnssecError::DenialProofFailed(format!(
                    "no matching NODATA NSEC with owner {qname}"
                )));
            };
            if nsec.types.contains(qtype) {
                return Err(DnssecError::DenialProofFailed(format!(
                    "NODATA NSEC bitmap unexpectedly contains queried type {qtype}"
                )));
            }
            if *qtype != RecordType::CNAME && nsec.types.contains(&RecordType::CNAME) {
                return Err(DnssecError::DenialProofFailed(
                    "NODATA NSEC bitmap contains CNAME".to_owned(),
                ));
            }
            Ok(())
        }
        DenialProofKind::NxDomain { closest_encloser } => {
            let covers_qname = nsecs
                .iter()
                .any(|(owner, nsec)| nsec_covers_name(zone, owner, &nsec.next_domain_name, qname));
            if !covers_qname {
                return Err(DnssecError::DenialProofFailed(format!(
                    "no NSEC interval covers NXDOMAIN qname {qname}"
                )));
            }

            if let Some(ce) = closest_encloser {
                let wildcard = ce.prepend_label(b"*")?;
                let covers_wildcard = nsecs.iter().any(|(owner, nsec)| {
                    nsec_covers_name(zone, owner, &nsec.next_domain_name, &wildcard)
                });
                if !covers_wildcard {
                    return Err(DnssecError::DenialProofFailed(format!(
                        "no NSEC interval proves wildcard non-existence for {wildcard}"
                    )));
                }
            }
            Ok(())
        }
    }
}

/// Cryptographically verifies all `NSEC` records and their matching `RRSIG(NSEC)` records in
/// `authority_records` against `zsk`, then validates [`verify_nsec_denial`].
///
/// # Errors
///
/// Returns [`DnssecError`] if any `NSEC` lacks a valid `RRSIG` or the denial proof is incomplete.
pub fn verify_nsec_denial_with_rrsigs(
    zone: &DnsName,
    qname: &DnsName,
    proof_kind: &DenialProofKind,
    authority_records: &[DnsRecord],
    zsk: &DnsKeyData,
    now_unix: u32,
) -> Result<(), DnssecError> {
    let nsec_records: Vec<DnsRecord> = authority_records
        .iter()
        .filter(|r| r.rtype == RecordType::NSEC)
        .cloned()
        .collect();
    if nsec_records.is_empty() {
        return Err(DnssecError::DenialProofFailed(
            "no NSEC records in authority section".to_owned(),
        ));
    }

    for nsec_rec in &nsec_records {
        let mut verified = false;
        for sig_rec in authority_records {
            if sig_rec.name == nsec_rec.name
                && let RData::RRSIG(rrsig) = &sig_rec.rdata
                && rrsig.type_covered == RecordType::NSEC
                && verify_rrsig_with_dnskey(
                    &nsec_rec.name,
                    rrsig,
                    std::slice::from_ref(nsec_rec),
                    zsk,
                    now_unix,
                )
                .is_ok()
            {
                verified = true;
                break;
            }
        }
        if !verified {
            return Err(DnssecError::DenialProofFailed(format!(
                "missing valid RRSIG(NSEC) for {}",
                nsec_rec.name
            )));
        }
    }

    verify_nsec_denial(zone, qname, proof_kind, &nsec_records)
}

fn validate_dnskey_for_signing(dnskey: &DnsKeyData) -> Result<(), DnssecError> {
    if dnskey.protocol != DNSKEY_PROTOCOL {
        return Err(DnssecError::InvalidDnsKey(format!(
            "unsupported DNSKEY protocol {}",
            dnskey.protocol
        )));
    }
    if dnskey.algorithm != DNSSEC_ALG_ECDSAP256SHA256 {
        return Err(DnssecError::InvalidDnsKey(format!(
            "unsupported DNSKEY algorithm {}",
            dnskey.algorithm
        )));
    }
    if (dnskey.flags & DNSKEY_FLAG_ZONE_KEY) == 0 {
        return Err(DnssecError::InvalidDnsKey(
            "DNSKEY does not have Zone Key flag set".to_owned(),
        ));
    }
    if (dnskey.flags & DNSKEY_FLAG_REVOKE) != 0 {
        return Err(DnssecError::InvalidDnsKey(
            "DNSKEY has REVOKE flag set".to_owned(),
        ));
    }
    if dnskey.public_key.len() != ECDSA_P256_PUBLIC_KEY_LEN {
        return Err(DnssecError::InvalidDnsKey(format!(
            "invalid ECDSAP256SHA256 public key length {} (expected {ECDSA_P256_PUBLIC_KEY_LEN})",
            dnskey.public_key.len()
        )));
    }
    Ok(())
}

fn verify_rrsig_timestamps(
    inception: u32,
    expiration: u32,
    now_unix: u32,
) -> Result<(), DnssecError> {
    // Reject inverted windows using RFC 1982 32-bit serial arithmetic.
    let window_span = i32::from_be_bytes(expiration.wrapping_sub(inception).to_be_bytes());
    if window_span < 0 {
        return Err(DnssecError::SignatureExpired {
            expiration,
            now: now_unix,
        });
    }
    let since_inception = i32::from_be_bytes(now_unix.wrapping_sub(inception).to_be_bytes());
    if since_inception < 0 {
        return Err(DnssecError::SignatureNotYetValid {
            inception,
            now: now_unix,
        });
    }
    let until_expiration = i32::from_be_bytes(expiration.wrapping_sub(now_unix).to_be_bytes());
    if until_expiration < 0 {
        return Err(DnssecError::SignatureExpired {
            expiration,
            now: now_unix,
        });
    }
    Ok(())
}

fn reconstruct_signed_owner(
    rrset_owner: &DnsName,
    rrsig_labels: u8,
) -> Result<DnsName, DnssecError> {
    let owner_labels: Vec<&[u8]> = rrset_owner.labels().collect();
    let label_count = usize::from(rrsig_labels);

    if label_count > owner_labels.len() {
        return Err(DnssecError::LabelsMismatch {
            rrsig_labels,
            owner_labels: owner_labels.len(),
        });
    }

    if label_count == owner_labels.len() {
        if rrset_owner.is_wildcard() {
            return Err(DnssecError::LabelsMismatch {
                rrsig_labels,
                owner_labels: owner_labels.len(),
            });
        }
        return Ok(rrset_owner.to_canonical());
    }

    // Wildcard synthesis per RFC 4035 §5.3.2: prepend "*" to rightmost `rrsig_labels` labels.
    let suffix_start = owner_labels.len() - label_count;
    let mut wildcard_labels: Vec<&[u8]> = Vec::with_capacity(1 + label_count);
    wildcard_labels.push(b"*");
    wildcard_labels.extend_from_slice(&owner_labels[suffix_start..]);
    Ok(DnsName::from_labels(wildcard_labels)?.to_canonical())
}
