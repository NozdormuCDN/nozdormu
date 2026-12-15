//! DNS domain name representation, wire compression/decompression, and `RFC 4034` §6.1 ordering.

use std::cmp::Ordering;
use std::collections::HashMap;
use std::fmt;
use std::hash::{Hash, Hasher};
use std::str::FromStr;

use crate::error::WireError;

/// Maximum permitted `RFC 1035` name compression pointer hops while decoding a single name.
pub const MAX_COMPRESSION_JUMPS: usize = 16;

/// Maximum length of a single DNS label in octets (`RFC 1035` §2.3.4).
pub const MAX_LABEL_LEN: usize = 63;

/// Maximum total uncompressed DNS domain name wire length in octets (`RFC 1035` §2.3.4).
pub const MAX_NAME_WIRE_LEN: usize = 255;

/// Validated DNS domain name stored in uncompressed wire octets.
///
/// - Each non-root label is `1..=63` octets and may contain arbitrary octets (`0x00..=0xFF`),
///   which is required by `RFC 4470`/`RFC 9824` DNSSEC white-lie `NSEC` predecessor/successor names.
/// - Total wire length including the terminating `0x00` root octet is `<= 255` octets.
/// - [`PartialEq`], [`Eq`], and [`Hash`] are ASCII-case-insensitive.
/// - [`Ord`] implements `RFC 4034` §6.1 canonical DNS name ordering (right-to-left label comparison
///   with ASCII uppercase letters folded to lowercase).
#[derive(Clone)]
pub struct DnsName {
    /// Uncompressed DNS wire octets ending with `0x00`.
    wire: Vec<u8>,
}

impl DnsName {
    /// Returns the DNS root domain `"."`.
    #[must_use]
    pub fn root() -> Self {
        Self { wire: vec![0] }
    }

    /// Returns `true` if this name is the root domain `"."`.
    #[must_use]
    pub fn is_root(&self) -> bool {
        self.wire.len() == 1 && self.wire[0] == 0
    }

    /// Constructs a [`DnsName`] from an iterator of raw label byte slices.
    ///
    /// # Errors
    ///
    /// Returns [`WireError::EmptyLabel`] if any label is empty, [`WireError::LabelTooLong`] if any
    /// label exceeds `63` bytes, or [`WireError::NameTooLong`] if the total wire length exceeds
    /// `255` bytes.
    pub fn from_labels<'a, I>(labels: I) -> Result<Self, WireError>
    where
        I: IntoIterator<Item = &'a [u8]>,
    {
        let mut wire = Vec::new();
        for label in labels {
            if label.is_empty() {
                return Err(WireError::EmptyLabel);
            }
            if label.len() > MAX_LABEL_LEN {
                return Err(WireError::LabelTooLong { len: label.len() });
            }
            let next_len = wire.len() + 1 + label.len() + 1;
            if next_len > MAX_NAME_WIRE_LEN {
                return Err(WireError::NameTooLong { len: next_len });
            }
            let len_byte = u8::try_from(label.len())
                .map_err(|_| WireError::LabelTooLong { len: label.len() })?;
            wire.push(len_byte);
            wire.extend_from_slice(label);
        }
        wire.push(0);
        Ok(Self { wire })
    }

    /// Validates and constructs a [`DnsName`] from uncompressed DNS wire bytes.
    ///
    /// Expects `wire` to contain exactly one complete uncompressed domain name ending at `0x00`.
    ///
    /// # Errors
    ///
    /// Returns an error if `wire` is empty, truncated, contains compression pointers or invalid
    /// label types, exceeds `255` bytes, or has trailing bytes after the terminating `0x00`.
    pub fn from_raw_wire(wire: &[u8]) -> Result<Self, WireError> {
        let (name, consumed) = decode_uncompressed_name(wire)?;
        if consumed != wire.len() {
            return Err(WireError::TrailingBytes {
                remaining: wire.len() - consumed,
            });
        }
        Ok(name)
    }

    /// Returns the uncompressed wire representation (preserving original label byte casing).
    #[must_use]
    pub fn as_wire(&self) -> &[u8] {
        &self.wire
    }

    /// Returns the `RFC 4034` §6.2 canonical uncompressed wire representation with all ASCII
    /// uppercase letters (`'A'..='Z'`) in labels converted to lowercase (`'a'..='z'`).
    #[must_use]
    pub fn canonical_wire(&self) -> Vec<u8> {
        let mut out = self.wire.clone();
        let mut idx = 0;
        while idx < out.len() {
            let len = usize::from(out[idx]);
            if len == 0 {
                break;
            }
            let start = idx + 1;
            let end = start + len;
            for b in &mut out[start..end] {
                *b = b.to_ascii_lowercase();
            }
            idx = end;
        }
        out
    }

    /// Returns a canonical ASCII-lowercased copy of this [`DnsName`].
    #[must_use]
    pub fn to_canonical(&self) -> Self {
        Self {
            wire: self.canonical_wire(),
        }
    }

    /// Iterates over the raw label byte slices from leftmost to rightmost (excluding root).
    #[must_use]
    pub fn labels(&self) -> LabelIter<'_> {
        LabelIter {
            wire: &self.wire,
            offset: 0,
        }
    }

    /// Returns the number of labels excluding the root label (`0` for `"."`, `2` for `"example.com."`).
    #[must_use]
    #[allow(clippy::cast_possible_truncation)]
    pub fn labels_count_without_root(&self) -> u8 {
        // Max wire length is 255 bytes; each non-root label consumes at least 2 bytes, so count <= 127.
        self.labels().count() as u8
    }

    /// Returns `true` if the leftmost label is `"*"`.
    #[must_use]
    pub fn is_wildcard(&self) -> bool {
        self.labels().next().is_some_and(|label| label == b"*")
    }

    /// Returns the parent domain name, or `None` if `self` is the root domain `"."`.
    #[must_use]
    pub fn parent(&self) -> Option<Self> {
        if self.is_root() {
            return None;
        }
        let first_len = usize::from(self.wire[0]);
        let rest = self.wire[1 + first_len..].to_vec();
        Some(Self { wire: rest })
    }

    /// Prepends a new leftmost label onto `self`.
    ///
    /// # Errors
    ///
    /// Returns [`WireError::EmptyLabel`], [`WireError::LabelTooLong`], or [`WireError::NameTooLong`].
    pub fn prepend_label(&self, label: &[u8]) -> Result<Self, WireError> {
        if label.is_empty() {
            return Err(WireError::EmptyLabel);
        }
        if label.len() > MAX_LABEL_LEN {
            return Err(WireError::LabelTooLong { len: label.len() });
        }
        let new_len = 1 + label.len() + self.wire.len();
        if new_len > MAX_NAME_WIRE_LEN {
            return Err(WireError::NameTooLong { len: new_len });
        }
        let len_byte =
            u8::try_from(label.len()).map_err(|_| WireError::LabelTooLong { len: label.len() })?;
        let mut wire = Vec::with_capacity(new_len);
        wire.push(len_byte);
        wire.extend_from_slice(label);
        wire.extend_from_slice(&self.wire);
        Ok(Self { wire })
    }

    /// Returns `true` if `self` is equal to `ancestor` or a strict subdomain of `ancestor`
    /// (ASCII-case-insensitive).
    #[must_use]
    pub fn is_subdomain_of(&self, ancestor: &Self) -> bool {
        let self_labels: Vec<&[u8]> = self.labels().collect();
        let anc_labels: Vec<&[u8]> = ancestor.labels().collect();
        if self_labels.len() < anc_labels.len() {
            return false;
        }
        let offset = self_labels.len() - anc_labels.len();
        self_labels[offset..]
            .iter()
            .zip(anc_labels.iter())
            .all(|(a, b)| a.eq_ignore_ascii_case(b))
    }

    /// Formats the domain name as ASCII lowercase with a trailing dot (`"."` for root).
    #[must_use]
    pub fn to_ascii_lowercase_string(&self) -> String {
        self.to_canonical().to_string()
    }

    /// Formats the domain name as ASCII lowercase without a trailing dot (`"."` for root).
    #[must_use]
    pub fn to_zone_origin_string(&self) -> String {
        if self.is_root() {
            return ".".to_owned();
        }
        let s = self.to_ascii_lowercase_string();
        s.strip_suffix('.').unwrap_or(&s).to_owned()
    }
}

/// Iterator over non-root labels of a [`DnsName`].
#[derive(Debug, Clone)]
pub struct LabelIter<'a> {
    wire: &'a [u8],
    offset: usize,
}

impl<'a> Iterator for LabelIter<'a> {
    type Item = &'a [u8];

    fn next(&mut self) -> Option<Self::Item> {
        let len = usize::from(*self.wire.get(self.offset)?);
        if len == 0 {
            return None;
        }
        let start = self.offset + 1;
        let end = start + len;
        let label = self.wire.get(start..end)?;
        self.offset = end;
        Some(label)
    }
}

impl PartialEq for DnsName {
    fn eq(&self, other: &Self) -> bool {
        if self.wire.len() != other.wire.len() {
            return false;
        }
        let mut a = self.labels();
        let mut b = other.labels();
        loop {
            match (a.next(), b.next()) {
                (Some(la), Some(lb)) => {
                    if !la.eq_ignore_ascii_case(lb) {
                        return false;
                    }
                }
                (None, None) => return true,
                _ => return false,
            }
        }
    }
}

impl Eq for DnsName {}

impl Hash for DnsName {
    fn hash<H: Hasher>(&self, state: &mut H) {
        for label in self.labels() {
            label.len().hash(state);
            for byte in label {
                byte.to_ascii_lowercase().hash(state);
            }
        }
        0u8.hash(state);
    }
}

impl PartialOrd for DnsName {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for DnsName {
    /// Compares two domain names in `RFC 4034` §6.1 canonical DNS name order.
    fn cmp(&self, other: &Self) -> Ordering {
        let a_labels: Vec<&[u8]> = self.labels().collect();
        let b_labels: Vec<&[u8]> = other.labels().collect();

        let mut a_rev = a_labels.iter().rev();
        let mut b_rev = b_labels.iter().rev();

        loop {
            match (a_rev.next(), b_rev.next()) {
                (Some(la), Some(lb)) => {
                    let min_len = la.len().min(lb.len());
                    for i in 0..min_len {
                        let ca = la[i].to_ascii_lowercase();
                        let cb = lb[i].to_ascii_lowercase();
                        match ca.cmp(&cb) {
                            Ordering::Equal => {}
                            non_eq => return non_eq,
                        }
                    }
                    match la.len().cmp(&lb.len()) {
                        Ordering::Equal => {}
                        non_eq => return non_eq,
                    }
                }
                (None, None) => return Ordering::Equal,
                (None, Some(_)) => return Ordering::Less,
                (Some(_), None) => return Ordering::Greater,
            }
        }
    }
}

impl fmt::Debug for DnsName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "DnsName(\"{self}\")")
    }
}

impl fmt::Display for DnsName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.is_root() {
            return f.write_str(".");
        }
        for label in self.labels() {
            for &b in label {
                match b {
                    b'.' => f.write_str("\\.")?,
                    b'\\' => f.write_str("\\\\")?,
                    0x21..=0x7E => write!(f, "{}", char::from(b))?,
                    other => write!(f, "\\{other:03}")?,
                }
            }
            f.write_str(".")?;
        }
        Ok(())
    }
}

impl FromStr for DnsName {
    type Err = WireError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let trimmed = s.trim();
        if trimmed.is_empty() || trimmed == "." {
            return Ok(Self::root());
        }

        let bytes = trimmed.as_bytes();
        let mut labels: Vec<Vec<u8>> = Vec::new();
        let mut current = Vec::new();
        let mut i = 0;

        while i < bytes.len() {
            match bytes[i] {
                b'.' => {
                    if current.is_empty() {
                        // Trailing dot on root was handled above; consecutive dots or leading dot
                        // are invalid.
                        return Err(WireError::EmptyLabel);
                    }
                    labels.push(current);
                    current = Vec::new();
                    i += 1;
                    // If that dot was the trailing dot at end of input, stop cleanly.
                    if i == bytes.len() {
                        break;
                    }
                }
                b'\\' => {
                    i += 1;
                    if i >= bytes.len() {
                        return Err(WireError::InvalidEscape);
                    }
                    if i + 2 < bytes.len()
                        && bytes[i].is_ascii_digit()
                        && bytes[i + 1].is_ascii_digit()
                        && bytes[i + 2].is_ascii_digit()
                    {
                        let val = u16::from(bytes[i] - b'0') * 100
                            + u16::from(bytes[i + 1] - b'0') * 10
                            + u16::from(bytes[i + 2] - b'0');
                        let octet = u8::try_from(val).map_err(|_| WireError::InvalidEscape)?;
                        current.push(octet);
                        i += 3;
                    } else {
                        current.push(bytes[i]);
                        i += 1;
                    }
                }
                ch => {
                    current.push(ch);
                    i += 1;
                }
            }
        }

        if !current.is_empty() {
            labels.push(current);
        }

        Self::from_labels(labels.iter().map(Vec::as_slice))
    }
}

/// Decodes a possibly compressed DNS domain name starting at `offset` within `packet`.
///
/// Only backward compression pointers (`target < current_offset` and `target >= 12`) are
/// accepted, and pointer indirection depth is bounded by [`MAX_COMPRESSION_JUMPS`].
///
/// Returns `(name, next_offset)` where `next_offset` is the byte offset immediately after the
/// name in the main stream (right after the `0x00` root label or right after the first 2-byte
/// compression pointer).
///
/// # Errors
///
/// Returns [`WireError`] on truncation, forward/header compression pointers, compression loops,
/// invalid label types, or names exceeding `255` octets.
pub(crate) fn decode_compressed_name(
    packet: &[u8],
    offset: usize,
) -> Result<(DnsName, usize), WireError> {
    decode_compressed_name_with_limit(packet, offset, packet.len())
}

/// Decodes a possibly compressed DNS domain name whose unjumped main-stream representation must
/// finish at or before `stream_limit`.
pub(crate) fn decode_compressed_name_with_limit(
    packet: &[u8],
    offset: usize,
    stream_limit: usize,
) -> Result<(DnsName, usize), WireError> {
    let mut cursor = offset;
    let mut end_offset = 0;
    let mut jumped = false;
    let mut jumps = 0usize;
    let mut wire = Vec::with_capacity(32);

    loop {
        let bound = if jumped { packet.len() } else { stream_limit };
        if cursor >= bound {
            return Err(WireError::UnexpectedEof);
        }
        let len_byte = *packet.get(cursor).ok_or(WireError::UnexpectedEof)?;

        match len_byte & 0xC0 {
            0x00 => {
                let label_len = usize::from(len_byte);
                if label_len == 0 {
                    if wire.len() + 1 > MAX_NAME_WIRE_LEN {
                        return Err(WireError::NameTooLong {
                            len: wire.len() + 1,
                        });
                    }
                    wire.push(0);
                    if !jumped {
                        end_offset = cursor + 1;
                    }
                    break;
                }
                let next_wire_len = wire.len() + 1 + label_len + 1;
                if next_wire_len > MAX_NAME_WIRE_LEN {
                    return Err(WireError::NameTooLong { len: next_wire_len });
                }
                let label_start = cursor + 1;
                let label_end = label_start + label_len;
                if label_end > bound {
                    return Err(WireError::UnexpectedEof);
                }
                let label = packet
                    .get(label_start..label_end)
                    .ok_or(WireError::UnexpectedEof)?;
                wire.push(len_byte);
                wire.extend_from_slice(label);
                cursor = label_end;
            }
            0xC0 => {
                if cursor + 2 > bound {
                    return Err(WireError::UnexpectedEof);
                }
                let b2 = *packet.get(cursor + 1).ok_or(WireError::UnexpectedEof)?;
                let target = (usize::from(len_byte & 0x3F) << 8) | usize::from(b2);

                if target == cursor {
                    return Err(WireError::CompressionLoop);
                }
                if target < 12 || target > cursor {
                    return Err(WireError::InvalidCompressionPointer {
                        offset: cursor,
                        target,
                    });
                }

                jumps += 1;
                if jumps > MAX_COMPRESSION_JUMPS {
                    return Err(WireError::CompressionLoop);
                }

                if !jumped {
                    end_offset = cursor + 2;
                    jumped = true;
                }
                cursor = target;
            }
            _ => return Err(WireError::InvalidLabelType(len_byte)),
        }
    }

    Ok((DnsName { wire }, end_offset))
}

/// Decodes an uncompressed DNS domain name from `bytes`, rejecting any compression pointers.
pub(crate) fn decode_uncompressed_name(bytes: &[u8]) -> Result<(DnsName, usize), WireError> {
    let mut cursor = 0usize;
    let mut wire = Vec::with_capacity(32);

    loop {
        let len_byte = *bytes.get(cursor).ok_or(WireError::UnexpectedEof)?;
        match len_byte & 0xC0 {
            0x00 => {
                let label_len = usize::from(len_byte);
                if label_len == 0 {
                    if wire.len() + 1 > MAX_NAME_WIRE_LEN {
                        return Err(WireError::NameTooLong {
                            len: wire.len() + 1,
                        });
                    }
                    wire.push(0);
                    cursor += 1;
                    break;
                }
                let next_wire_len = wire.len() + 1 + label_len + 1;
                if next_wire_len > MAX_NAME_WIRE_LEN {
                    return Err(WireError::NameTooLong { len: next_wire_len });
                }
                let start = cursor + 1;
                let end = start + label_len;
                let label = bytes.get(start..end).ok_or(WireError::UnexpectedEof)?;
                wire.push(len_byte);
                wire.extend_from_slice(label);
                cursor = end;
            }
            0xC0 => {
                let b2 = bytes.get(cursor + 1).copied().unwrap_or(0);
                let target = (usize::from(len_byte & 0x3F) << 8) | usize::from(b2);
                return Err(WireError::InvalidCompressionPointer {
                    offset: cursor,
                    target,
                });
            }
            _ => return Err(WireError::InvalidLabelType(len_byte)),
        }
    }

    Ok((DnsName { wire }, cursor))
}

/// `RFC 1035` §4.1.4 name compression table used during message encoding.
#[derive(Debug, Default)]
pub(crate) struct CompressionTable {
    offsets: HashMap<DnsName, u16>,
}

impl CompressionTable {
    /// Encodes `name` into `buf` using `RFC 1035` suffix compression where possible.
    pub(crate) fn write_compressed(&mut self, name: &DnsName, buf: &mut Vec<u8>) {
        if name.is_root() {
            buf.push(0);
            return;
        }

        // Collect all label slices and suffix starting positions in `name.wire`.
        let raw = name.as_wire();
        let mut label_offsets: Vec<(usize, &[u8])> = Vec::new();
        let mut pos = 0usize;
        while pos < raw.len() {
            let len = usize::from(raw[pos]);
            if len == 0 {
                break;
            }
            let start = pos + 1;
            let end = start + len;
            label_offsets.push((pos, &raw[start..end]));
            pos = end;
        }

        for (idx, (wire_pos, label)) in label_offsets.iter().enumerate() {
            let suffix = DnsName {
                wire: raw[*wire_pos..].to_vec(),
            };
            if let Some(&ptr) = self.offsets.get(&suffix) {
                let word = 0xC000u16 | (ptr & 0x3FFF);
                buf.extend_from_slice(&word.to_be_bytes());
                return;
            }
            let current_buf_offset = buf.len();
            if current_buf_offset < 0x4000
                && let Ok(ptr) = u16::try_from(current_buf_offset)
            {
                self.offsets.insert(suffix, ptr);
            }
            buf.push(raw[*wire_pos]);
            buf.extend_from_slice(label);

            if idx + 1 == label_offsets.len() {
                buf.push(0);
            }
        }
    }
}
