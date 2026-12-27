//! `ECDSAP256SHA256` (`RFC 6605`) key pair management, `DNSKEY` `RDATA`, key tags, and `DS` Type 2.

use std::fmt;
use std::sync::Arc;

use aws_lc_rs::digest::{Context, SHA256};
use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair};
use nozdormu_dns_wire::{DnsKeyData, DnsName, DsData};
use zeroize::Zeroizing;

use crate::error::DnssecError;

/// `DNSSEC` algorithm number for `ECDSAP256SHA256` (`RFC 6605`).
pub const DNSSEC_ALG_ECDSAP256SHA256: u8 = 13;

/// `DNSKEY` protocol field (`RFC 4034` §2.1.2, always `3`).
pub const DNSKEY_PROTOCOL: u8 = 3;

/// `DNSKEY` flags for a Zone Signing Key (`ZSK`, Zone Key bit set).
pub const DNSKEY_FLAGS_ZSK: u16 = 256;

/// `DNSKEY` flags for a Key Signing Key (`KSK`, Zone Key + Secure Entry Point bits set).
pub const DNSKEY_FLAGS_KSK: u16 = 257;

/// `DS` digest type for `SHA-256` (`RFC 4509`).
pub const DS_DIGEST_SHA256: u8 = 2;

/// Expected byte length of an uncompressed `P-256` `SEC1` public key (`0x04 || X || Y`).
const P256_UNCOMPRESSED_SEC1_LEN: usize = 65;

/// Expected byte length of `DNSKEY` public key material for `ECDSAP256SHA256` (`X || Y`).
pub(crate) const ECDSA_P256_PUBLIC_KEY_LEN: usize = 64;

/// `ECDSAP256SHA256` (`Algorithm 13`) signing key pair backed by `aws-lc-rs`.
#[derive(Clone)]
pub struct DnssecKeyPair {
    inner: Arc<EcdsaKeyPair>,
    rng: SystemRandom,
}

impl fmt::Debug for DnssecKeyPair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DnssecKeyPair")
            .field("algorithm", &DNSSEC_ALG_ECDSAP256SHA256)
            .field("public_key_len", &self.inner.public_key().as_ref().len())
            .finish_non_exhaustive()
    }
}

impl DnssecKeyPair {
    /// Generates a fresh `ECDSAP256SHA256` key pair using `aws_lc_rs::rand::SystemRandom`.
    ///
    /// # Errors
    ///
    /// Returns [`DnssecError::Crypto`] if `aws-lc-rs` key generation fails.
    pub fn generate() -> Result<Self, DnssecError> {
        let rng = SystemRandom::new();
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng)?;
        let inner = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8.as_ref())?;
        Ok(Self {
            inner: Arc::new(inner),
            rng,
        })
    }

    /// Loads an `ECDSAP256SHA256` key pair from `PKCS#8` DER bytes.
    ///
    /// # Errors
    ///
    /// Returns [`DnssecError::KeyRejected`] if the DER bytes are malformed or not a `P-256` key.
    pub fn from_pkcs8_der(pkcs8_der: &[u8]) -> Result<Self, DnssecError> {
        let inner = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8_der)?;
        Ok(Self {
            inner: Arc::new(inner),
            rng: SystemRandom::new(),
        })
    }

    /// Exports this key pair as zeroizing `PKCS#8` v1 DER bytes.
    ///
    /// # Errors
    ///
    /// Returns [`DnssecError::Crypto`] if `PKCS#8` serialization fails.
    pub fn to_pkcs8_der(&self) -> Result<Zeroizing<Vec<u8>>, DnssecError> {
        let doc = self.inner.to_pkcs8v1()?;
        Ok(Zeroizing::new(doc.as_ref().to_vec()))
    }

    /// Returns the raw uncompressed `SEC1` public key bytes (`65` bytes: `0x04 || X || Y`).
    #[must_use]
    pub fn public_key_sec1(&self) -> &[u8] {
        self.inner.public_key().as_ref()
    }

    /// Builds [`DnsKeyData`] (`protocol = 3`, `algorithm = 13`) from this key pair with `flags`.
    ///
    /// # Errors
    ///
    /// Returns [`DnssecError::InvalidPublicKey`] if the underlying public key is not `65`-byte
    /// uncompressed `SEC1`.
    pub fn to_dnskey(&self, flags: u16) -> Result<DnsKeyData, DnssecError> {
        dnskey_rdata_from_public_key(flags, self.public_key_sec1())
    }

    /// Computes the `RFC 4034` Appendix B key tag for this key pair under the given `DNSKEY` `flags`.
    ///
    /// # Errors
    ///
    /// Returns [`DnssecError::InvalidPublicKey`] if the public key format is invalid.
    pub fn key_tag(&self, flags: u16) -> Result<u16, DnssecError> {
        let dnskey = self.to_dnskey(flags)?;
        Ok(compute_key_tag(&dnskey_wire_rdata(&dnskey)))
    }

    /// Signs `message` with `ECDSA_P256_SHA256_FIXED_SIGNING`, returning the `64`-byte `R || S`
    /// signature.
    ///
    /// # Errors
    ///
    /// Returns [`DnssecError::Crypto`] if `aws-lc-rs` signing fails.
    pub fn sign(&self, message: &[u8]) -> Result<Vec<u8>, DnssecError> {
        let sig = self.inner.sign(&self.rng, message)?;
        Ok(sig.as_ref().to_vec())
    }
}

/// Converts an uncompressed `SEC1` `P-256` public key (`65` bytes: `0x04 || X || Y`) into
/// [`DnsKeyData`] (`protocol = 3`, `algorithm = 13`), stripping the `0x04` prefix to `64`-byte
/// `X || Y`.
///
/// # Errors
///
/// Returns [`DnssecError::InvalidPublicKey`] if `pk_bytes.len() != 65` or `pk_bytes[0] != 0x04`.
pub fn dnskey_rdata_from_public_key(
    flags: u16,
    pk_bytes: &[u8],
) -> Result<DnsKeyData, DnssecError> {
    if pk_bytes.len() != P256_UNCOMPRESSED_SEC1_LEN || pk_bytes[0] != 0x04 {
        return Err(DnssecError::InvalidPublicKey {
            len: pk_bytes.len(),
        });
    }
    Ok(DnsKeyData {
        flags,
        protocol: DNSKEY_PROTOCOL,
        algorithm: DNSSEC_ALG_ECDSAP256SHA256,
        public_key: pk_bytes[1..].to_vec(),
    })
}

/// Serializes [`DnsKeyData`] into canonical `DNSKEY` wire `RDATA` (`flags || protocol || alg || pk`).
#[must_use]
pub fn dnskey_wire_rdata(dnskey: &DnsKeyData) -> Vec<u8> {
    dnskey.encode()
}

/// Computes the `RFC 4034` Appendix B key tag over raw `DNSKEY` `RDATA` wire bytes.
#[must_use]
pub fn compute_key_tag(dnskey_rdata: &[u8]) -> u16 {
    let mut ac: u32 = 0;
    for (idx, &byte) in dnskey_rdata.iter().enumerate() {
        ac += if (idx & 1) != 0 {
            u32::from(byte)
        } else {
            u32::from(byte) << 8
        };
    }
    ac += (ac >> 16) & 0xFFFF;
    let [_, _, hi, lo] = ac.to_be_bytes();
    u16::from_be_bytes([hi, lo])
}

/// Computes the `RFC 4509` `SHA-256` Delegation Signer (`DS`, Digest Type `2`) digest:
/// `SHA256(owner.canonical_wire() || dnskey_rdata)`.
#[must_use]
pub fn compute_ds_sha256(owner: &DnsName, dnskey_rdata: &[u8]) -> [u8; 32] {
    let mut ctx = Context::new(&SHA256);
    ctx.update(&owner.canonical_wire());
    ctx.update(dnskey_rdata);
    let digest = ctx.finish();
    let mut out = [0u8; 32];
    out.copy_from_slice(digest.as_ref());
    out
}

/// Constructs a complete [`DsData`] (`Digest Type 2`, `SHA-256`) for `dnskey` at `owner`.
#[must_use]
pub fn compute_ds_data(owner: &DnsName, dnskey: &DnsKeyData) -> DsData {
    let wire = dnskey_wire_rdata(dnskey);
    let key_tag = compute_key_tag(&wire);
    let digest = compute_ds_sha256(owner, &wire);
    DsData {
        key_tag,
        algorithm: dnskey.algorithm,
        digest_type: DS_DIGEST_SHA256,
        digest: digest.to_vec(),
    }
}
