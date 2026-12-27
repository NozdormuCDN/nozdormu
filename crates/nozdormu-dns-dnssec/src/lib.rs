#![forbid(unsafe_code)]
//! Online `ECDSAP256SHA256` (`RFC 6605`) `DNSSEC` signer, `DS` Type 2 exporter, `RFC 4470`
//! compact white-lie `NSEC` generator, 64-shard `RRSIG` micro-cache, and independent verifier
//! backed exclusively by `aws-lc-rs`.

pub mod cache;
pub mod error;
pub mod key;
pub mod nsec;
pub mod signing;
pub mod verify;

pub use cache::{
    DEFAULT_EXPIRATION_HORIZON_SECS, DEFAULT_INCEPTION_BACKDATE_SECS,
    DEFAULT_MAX_ENTRIES_PER_SHARD, DEFAULT_SIG_SLOT_SECS, RRSIG_CACHE_SHARDS, RrsigCacheKey,
    RrsigCacheStats, ShardedRrsigCache, compute_slot_window,
};
pub use error::DnssecError;
pub use key::{
    DNSKEY_FLAGS_KSK, DNSKEY_FLAGS_ZSK, DNSKEY_PROTOCOL, DNSSEC_ALG_ECDSAP256SHA256,
    DS_DIGEST_SHA256, DnssecKeyPair, compute_ds_data, compute_ds_sha256, compute_key_tag,
    dnskey_rdata_from_public_key, dnskey_wire_rdata,
};
pub use nsec::{
    NsecDenialProof, build_nodata_nsec, build_nxdomain_nsec, canonical_epsilon_successor,
    canonical_epsilon_successor_in_zone, canonical_predecessor, canonical_predecessor_in_zone,
    canonical_successor, canonical_successor_in_zone,
};
pub use signing::{
    DEFAULT_DNSKEY_TTL, ZoneSigningState, build_rrset_signing_input, canonical_name_hash,
    canonical_rrset_hash, canonical_sorted_rdatas, compute_rrsig_labels,
};
pub use verify::{
    DenialProofKind, nsec_covers_name, verify_ds_against_dnskey, verify_nsec_denial,
    verify_nsec_denial_with_rrsigs, verify_rrsig_with_dnskey,
};
