//! `DNSSEC` resource record payloads (`DNSKEY`, `RRSIG`, `NSEC`, `DS`, and `NsecTypeBitmap`).

use std::collections::BTreeSet;

use crate::error::WireError;
use crate::name::{DnsName, decode_uncompressed_name};
use crate::types::RecordType;

/// `DNSKEY` `RDATA` (`RFC 4034` §2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsKeyData {
    /// Key flags (`256` = ZSK, `257` = KSK).
    pub flags: u16,
    /// Protocol field (must be `3` per `RFC 4034` §2.1.2).
    pub protocol: u8,
    /// Cryptographic algorithm number (e.g. `13` for `ECDSAP256SHA256`).
    pub algorithm: u8,
    /// Public key material (`64` bytes `X || Y` for `ECDSAP256SHA256`).
    pub public_key: Vec<u8>,
}

impl DnsKeyData {
    /// Decodes a `DNSKEY` `RDATA` slice.
    ///
    /// # Errors
    ///
    /// Returns [`WireError::UnexpectedEof`] if fewer than `4` bytes are present.
    pub fn decode(rdata: &[u8]) -> Result<Self, WireError> {
        if rdata.len() < 4 {
            return Err(WireError::UnexpectedEof);
        }
        Ok(Self {
            flags: u16::from_be_bytes([rdata[0], rdata[1]]),
            protocol: rdata[2],
            algorithm: rdata[3],
            public_key: rdata[4..].to_vec(),
        })
    }

    /// Encodes this `DNSKEY` `RDATA` into wire bytes.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(4 + self.public_key.len());
        out.extend_from_slice(&self.flags.to_be_bytes());
        out.push(self.protocol);
        out.push(self.algorithm);
        out.extend_from_slice(&self.public_key);
        out
    }
}

/// `RRSIG` `RDATA` (`RFC 4034` §3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RrsigData {
    /// `RRTYPE` of the covered `RRset`.
    pub type_covered: RecordType,
    /// Cryptographic algorithm number.
    pub algorithm: u8,
    /// Number of non-wildcard, non-root labels in the covered owner name.
    pub labels: u8,
    /// Original `TTL` of the covered `RRset`.
    pub original_ttl: u32,
    /// Signature expiration Unix timestamp (32-bit serial arithmetic).
    pub expiration: u32,
    /// Signature inception Unix timestamp.
    pub inception: u32,
    /// Signing key tag (`RFC 4034` Appendix B).
    pub key_tag: u16,
    /// Canonical zone signer name (always uncompressed).
    pub signer_name: DnsName,
    /// Raw cryptographic signature bytes.
    pub signature: Vec<u8>,
}

impl RrsigData {
    /// Decodes an `RRSIG` `RDATA` slice.
    ///
    /// # Errors
    ///
    /// Returns [`WireError`] on truncation or compressed/invalid `signer_name`.
    pub fn decode(rdata: &[u8]) -> Result<Self, WireError> {
        if rdata.len() < 18 {
            return Err(WireError::UnexpectedEof);
        }
        let type_covered = RecordType::from_u16(u16::from_be_bytes([rdata[0], rdata[1]]));
        let algorithm = rdata[2];
        let labels = rdata[3];
        let original_ttl = u32::from_be_bytes([rdata[4], rdata[5], rdata[6], rdata[7]]);
        let expiration = u32::from_be_bytes([rdata[8], rdata[9], rdata[10], rdata[11]]);
        let inception = u32::from_be_bytes([rdata[12], rdata[13], rdata[14], rdata[15]]);
        let key_tag = u16::from_be_bytes([rdata[16], rdata[17]]);
        let (signer_name, consumed) = decode_uncompressed_name(&rdata[18..])?;
        let signature = rdata[18 + consumed..].to_vec();

        Ok(Self {
            type_covered,
            algorithm,
            labels,
            original_ttl,
            expiration,
            inception,
            key_tag,
            signer_name,
            signature,
        })
    }

    /// Returns the `RFC 4034` §3.1.8 signing prefix (`RRSIG_RDATA` without the `signature` field,
    /// using canonical lowercase uncompressed `signer_name`).
    #[must_use]
    pub fn signing_prefix_wire(&self) -> Vec<u8> {
        let signer_wire = self.signer_name.canonical_wire();
        let mut out = Vec::with_capacity(18 + signer_wire.len());
        out.extend_from_slice(&self.type_covered.to_u16().to_be_bytes());
        out.push(self.algorithm);
        out.push(self.labels);
        out.extend_from_slice(&self.original_ttl.to_be_bytes());
        out.extend_from_slice(&self.expiration.to_be_bytes());
        out.extend_from_slice(&self.inception.to_be_bytes());
        out.extend_from_slice(&self.key_tag.to_be_bytes());
        out.extend_from_slice(&signer_wire);
        out
    }

    /// Encodes the full `RRSIG` `RDATA` (`signer_name` uncompressed).
    #[must_use]
    pub fn encode(&self, canonical: bool) -> Vec<u8> {
        let signer_wire = if canonical {
            self.signer_name.canonical_wire()
        } else {
            self.signer_name.as_wire().to_vec()
        };
        let mut out = Vec::with_capacity(18 + signer_wire.len() + self.signature.len());
        out.extend_from_slice(&self.type_covered.to_u16().to_be_bytes());
        out.push(self.algorithm);
        out.push(self.labels);
        out.extend_from_slice(&self.original_ttl.to_be_bytes());
        out.extend_from_slice(&self.expiration.to_be_bytes());
        out.extend_from_slice(&self.inception.to_be_bytes());
        out.extend_from_slice(&self.key_tag.to_be_bytes());
        out.extend_from_slice(&signer_wire);
        out.extend_from_slice(&self.signature);
        out
    }
}

/// `RFC 4034` §4.1.2 `NSEC` Type Bit Maps encoder and decoder.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct NsecTypeBitmap {
    types: Vec<RecordType>,
}

impl NsecTypeBitmap {
    /// Creates a normalized, sorted, deduplicated [`NsecTypeBitmap`] from a list of record types.
    #[must_use]
    pub fn from_types(types: &[RecordType]) -> Self {
        let set: BTreeSet<u16> = types.iter().map(|t| t.to_u16()).collect();
        let normalized = set.into_iter().map(RecordType::from_u16).collect();
        Self { types: normalized }
    }

    /// Returns the sorted, deduplicated [`RecordType`] list represented by this bitmap.
    #[must_use]
    pub fn types(&self) -> &[RecordType] {
        &self.types
    }

    /// Consumes `self` and returns the underlying sorted [`RecordType`] vector.
    #[must_use]
    pub fn into_types(self) -> Vec<RecordType> {
        self.types
    }

    /// Returns `true` if `rtype` is present in the bitmap.
    #[must_use]
    pub fn contains(&self, rtype: RecordType) -> bool {
        self.types.binary_search(&rtype).is_ok()
    }

    /// Encodes a slice of [`RecordType`]s into `RFC 4034` §4.1.2 window bitmap wire octets.
    #[must_use]
    pub fn encode_types(types: &[RecordType]) -> Vec<u8> {
        if types.is_empty() {
            return Vec::new();
        }
        let sorted: BTreeSet<u16> = types.iter().map(|t| t.to_u16()).collect();
        let mut out = Vec::new();

        let mut current_window: Option<u8> = None;
        let mut bitmap = [0u8; 32];
        let mut max_byte_idx = 0usize;

        for code in sorted {
            let window = u8::try_from(code >> 8).unwrap_or(0);
            let low = u8::try_from(code & 0xFF).unwrap_or(0);
            let byte_idx = usize::from(low >> 3);
            let bit_mask = 0x80u8 >> (low & 0x07);

            match current_window {
                Some(prev) if prev != window => {
                    out.push(prev);
                    let len = u8::try_from(max_byte_idx + 1).unwrap_or(32);
                    out.push(len);
                    out.extend_from_slice(&bitmap[..=max_byte_idx]);
                    bitmap = [0u8; 32];
                    max_byte_idx = 0;
                }
                _ => {}
            }

            current_window = Some(window);
            bitmap[byte_idx] |= bit_mask;
            if byte_idx > max_byte_idx {
                max_byte_idx = byte_idx;
            }
        }

        if let Some(window) = current_window {
            out.push(window);
            let len = u8::try_from(max_byte_idx + 1).unwrap_or(32);
            out.push(len);
            out.extend_from_slice(&bitmap[..=max_byte_idx]);
        }

        out
    }

    /// Encodes this [`NsecTypeBitmap`] into `RFC 4034` §4.1.2 wire octets.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        Self::encode_types(&self.types)
    }

    /// Decodes `RFC 4034` §4.1.2 window bitmap wire octets into a sorted [`Vec<RecordType>`].
    ///
    /// # Errors
    ///
    /// Returns [`WireError::InvalidRData`] or [`WireError::UnexpectedEof`] if the bitmap is
    /// empty, window order is not strictly ascending, a bitmap length is outside `1..=32`, or a
    /// bitmap has trailing zero octets.
    pub fn decode_types(bytes: &[u8]) -> Result<Vec<RecordType>, WireError> {
        if bytes.is_empty() {
            return Err(WireError::InvalidRData {
                rtype: RecordType::NSEC,
                reason: "NSEC type bit map must contain at least one window block".to_owned(),
            });
        }
        let mut out = Vec::new();
        let mut cursor = 0usize;
        let mut prev_window: Option<u8> = None;

        while cursor < bytes.len() {
            let hdr = bytes
                .get(cursor..cursor + 2)
                .ok_or(WireError::UnexpectedEof)?;
            let window = hdr[0];
            let bitmap_len = usize::from(hdr[1]);
            cursor += 2;

            if let Some(prev) = prev_window
                && window <= prev
            {
                return Err(WireError::InvalidRData {
                    rtype: RecordType::NSEC,
                    reason: format!(
                        "NSEC bitmap windows must strictly increase ({prev} then {window})"
                    ),
                });
            }
            prev_window = Some(window);

            if !(1..=32).contains(&bitmap_len) {
                return Err(WireError::InvalidRData {
                    rtype: RecordType::NSEC,
                    reason: format!("NSEC bitmap length {bitmap_len} outside 1..=32"),
                });
            }

            let bitmap = bytes
                .get(cursor..cursor + bitmap_len)
                .ok_or(WireError::UnexpectedEof)?;
            cursor += bitmap_len;

            if bitmap[bitmap_len - 1] == 0 {
                return Err(WireError::InvalidRData {
                    rtype: RecordType::NSEC,
                    reason: "NSEC bitmap must not contain trailing zero bytes".to_owned(),
                });
            }

            for (byte_idx, &octet) in bitmap.iter().enumerate() {
                if octet == 0 {
                    continue;
                }
                for bit in 0..8usize {
                    if (octet & (0x80u8 >> bit)) != 0 {
                        let low = u16::try_from(byte_idx * 8 + bit).unwrap_or(0);
                        let code = (u16::from(window) << 8) | low;
                        out.push(RecordType::from_u16(code));
                    }
                }
            }
        }

        Ok(out)
    }

    /// Decodes `RFC 4034` §4.1.2 wire octets into an [`NsecTypeBitmap`].
    ///
    /// # Errors
    ///
    /// Returns [`WireError`] on malformed window bitmap octets.
    pub fn decode(bytes: &[u8]) -> Result<Self, WireError> {
        Ok(Self {
            types: Self::decode_types(bytes)?,
        })
    }
}

/// `NSEC` `RDATA` (`RFC 4034` §4).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NsecData {
    /// Next canonical domain name in the zone (always uncompressed).
    pub next_domain_name: DnsName,
    /// Set of `RRTYPE`s present at the owner name.
    pub types: Vec<RecordType>,
}

impl NsecData {
    /// Decodes an `NSEC` `RDATA` slice.
    ///
    /// # Errors
    ///
    /// Returns [`WireError`] on invalid `next_domain_name` or malformed type bitmap.
    pub fn decode(rdata: &[u8]) -> Result<Self, WireError> {
        let (next_domain_name, consumed) = decode_uncompressed_name(rdata)?;
        let types = NsecTypeBitmap::decode_types(&rdata[consumed..])?;
        Ok(Self {
            next_domain_name,
            types,
        })
    }

    /// Encodes this `NSEC` `RDATA` (`next_domain_name` uncompressed).
    #[must_use]
    pub fn encode(&self, canonical: bool) -> Vec<u8> {
        let next_wire = if canonical {
            self.next_domain_name.canonical_wire()
        } else {
            self.next_domain_name.as_wire().to_vec()
        };
        let bitmap = NsecTypeBitmap::encode_types(&self.types);
        let mut out = Vec::with_capacity(next_wire.len() + bitmap.len());
        out.extend_from_slice(&next_wire);
        out.extend_from_slice(&bitmap);
        out
    }
}

/// `DS` (Delegation Signer) `RDATA` (`RFC 4034` §5 / `RFC 4509`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DsData {
    /// Referenced `DNSKEY` key tag.
    pub key_tag: u16,
    /// `DNSSEC` algorithm number.
    pub algorithm: u8,
    /// Digest algorithm (`2` = `SHA-256`).
    pub digest_type: u8,
    /// Raw digest octets (`32` bytes for `SHA-256`).
    pub digest: Vec<u8>,
}

impl DsData {
    /// Decodes a `DS` `RDATA` slice.
    ///
    /// # Errors
    ///
    /// Returns [`WireError::UnexpectedEof`] if fewer than `4` bytes are present or [`WireError::InvalidRData`]
    /// if the digest is empty.
    pub fn decode(rdata: &[u8]) -> Result<Self, WireError> {
        if rdata.len() < 4 {
            return Err(WireError::UnexpectedEof);
        }
        if rdata.len() == 4 {
            return Err(WireError::InvalidRData {
                rtype: RecordType::DS,
                reason: "DS digest must not be empty".to_owned(),
            });
        }
        Ok(Self {
            key_tag: u16::from_be_bytes([rdata[0], rdata[1]]),
            algorithm: rdata[2],
            digest_type: rdata[3],
            digest: rdata[4..].to_vec(),
        })
    }

    /// Encodes this `DS` `RDATA` into wire bytes.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(4 + self.digest.len());
        out.extend_from_slice(&self.key_tag.to_be_bytes());
        out.push(self.algorithm);
        out.push(self.digest_type);
        out.extend_from_slice(&self.digest);
        out
    }
}
