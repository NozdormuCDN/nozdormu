//! Error types for `nozdormu-dns-dnssec`.

use nozdormu_dns_wire::{RecordType, WireError};
use thiserror::Error;

/// Errors returned by `DNSSEC` key management, signing, `NSEC` construction, and verification.
#[derive(Debug, Error)]
pub enum DnssecError {
    /// Cryptographic key generation or signing failed inside `aws-lc-rs`.
    #[error("cryptographic operation failed: {0}")]
    Crypto(String),

    /// Input `PKCS#8` DER or key material was rejected.
    #[error("key rejected: {0}")]
    KeyRejected(String),

    /// Public key bytes did not match expected uncompressed `P-256` `SEC1` format (`0x04 || X || Y`).
    #[error(
        "invalid uncompressed P-256 public key (expected 65 bytes starting with 0x04, got {len})"
    )]
    InvalidPublicKey {
        /// Actual byte length observed.
        len: usize,
    },

    /// `DNSKEY` parameters (protocol, algorithm, or flags) are invalid or unsupported.
    #[error("invalid DNSKEY: {0}")]
    InvalidDnsKey(String),

    /// `DS` record verification failed against the candidate `DNSKEY`.
    #[error("DS verification failed: {0}")]
    DsMismatch(String),

    /// `RRset` cannot be signed or verified because it is empty or heterogeneous.
    #[error("invalid RRset for DNSSEC signing/verification: {0}")]
    InvalidRrset(String),

    /// `RRSIG` `labels` field is inconsistent with the covered owner name.
    #[error("RRSIG labels mismatch: rrsig.labels={rrsig_labels}, owner_labels={owner_labels}")]
    LabelsMismatch {
        /// `labels` value recorded in `RRSIG`.
        rrsig_labels: u8,
        /// Number of non-root labels in the covered owner name.
        owner_labels: usize,
    },

    /// `RRSIG` `signer_name` is not an ancestor of (or equal to) the covered owner name.
    #[error("RRSIG signer {signer} is not authoritative for {owner}")]
    SignerMismatch {
        /// `signer_name` in `RRSIG`.
        signer: String,
        /// Owner name of the `RRset`.
        owner: String,
    },

    /// `RRSIG` `key_tag` or algorithm did not match the candidate `DNSKEY`.
    #[error("RRSIG key mismatch: {0}")]
    KeyMismatch(String),

    /// `RRSIG` signature is expired at the evaluation timestamp.
    #[error("RRSIG signature expired (expiration={expiration}, now={now})")]
    SignatureExpired {
        /// Signature expiration Unix timestamp.
        expiration: u32,
        /// Current verification Unix timestamp.
        now: u32,
    },

    /// `RRSIG` signature is not yet valid at the evaluation timestamp.
    #[error("RRSIG signature not yet valid (inception={inception}, now={now})")]
    SignatureNotYetValid {
        /// Signature inception Unix timestamp.
        inception: u32,
        /// Current verification Unix timestamp.
        now: u32,
    },

    /// Cryptographic signature verification failed.
    #[error("RRSIG cryptographic signature verification failed")]
    SignatureInvalid,

    /// `NSEC` denial-of-existence proof is invalid or incomplete.
    #[error("NSEC denial proof failed: {0}")]
    DenialProofFailed(String),

    /// Cannot construct a canonical predecessor/successor for the given domain name.
    #[error("cannot compute canonical neighbor for domain name: {0}")]
    InvalidNameBoundary(String),

    /// `ZoneSigningState` configuration or key role mismatch.
    #[error("invalid zone signing state: {0}")]
    InvalidZoneState(String),

    /// Underlying DNS wire codec error.
    #[error("wire codec error: {0}")]
    Wire(#[from] WireError),
}

impl From<aws_lc_rs::error::Unspecified> for DnssecError {
    fn from(_: aws_lc_rs::error::Unspecified) -> Self {
        Self::Crypto("aws-lc-rs unspecified cryptographic error".to_owned())
    }
}

impl From<aws_lc_rs::error::KeyRejected> for DnssecError {
    fn from(err: aws_lc_rs::error::KeyRejected) -> Self {
        Self::KeyRejected(err.to_string())
    }
}

pub(crate) fn ensure_same_rrtype(
    expected: RecordType,
    actual: RecordType,
) -> Result<(), DnssecError> {
    if expected == actual {
        Ok(())
    } else {
        Err(DnssecError::InvalidRrset(format!(
            "expected RRTYPE {expected}, found {actual}"
        )))
    }
}
