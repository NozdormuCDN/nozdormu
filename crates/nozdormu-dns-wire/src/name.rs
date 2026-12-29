//! DNS domain name representation, wire compression/decompression, and `RFC 4034` §6.1 ordering.

use std::cmp::Ordering;
use std::fmt;
use std::hash::{Hash, Hasher};
use std::str::FromStr;

use smallvec::{SmallVec, smallvec};

use crate::error::WireError;

/// Maximum permitted `RFC 1035` name compression pointer hops while decoding a single name.
pub const MAX_COMPRESSION_JUMPS: usize = 16;

/// Maximum length of a single DNS label in octets (`RFC 1035` §2.3.4).
pub const MAX_LABEL_LEN: usize = 63;

/// Maximum total uncompressed DNS domain name wire length in octets (`RFC 1035` §2.3.4).
pub const MAX_NAME_WIRE_LEN: usize = 255;

/// Inline stack capacity for [`DnsName`] wire bytes (`<= 64` octets require `0` heap allocations).
const INLINE_NAME_CAP: usize = 64;

/// Maximum tracked suffix slots in the stack-resident [`CompressionTable`].
const MAX_COMPRESSION_SLOTS: usize = 32;

/// Validated DNS domain name stored in uncompressed wire octets (`SmallVec<[u8; 64]>` inline).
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
    wire: SmallVec<[u8; INLINE_NAME_CAP]>,
}

impl DnsName {
    /// Returns the DNS root domain `"."`.
    #[must_use]
    pub fn root() -> Self {
        Self { wire: smallvec![0] }
    }

    /// Returns `true` if this name is the root domain `"."`.
    #[must_use]
    pub fn is_root(&self) -> bool {
        self.wire.len() == 1 && self.wire[0] == 0
    }

    /// Constructs a [`DnsName`] from an already-validated uncompressed wire slice ending with `0x00`.
    pub(crate) fn from_validated_wire_slice(slice: &[u8]) -> Self {
        Self {
            wire: SmallVec::from_slice(slice),
        }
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
        let mut wire = SmallVec::<[u8; INLINE_NAME_CAP]>::new();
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

    /// Returns `true` if all ASCII letters in label bytes are already lowercase.
    #[must_use]
    pub fn is_canonical(&self) -> bool {
        let mut idx = 0;
        while idx < self.wire.len() {
            let len = usize::from(self.wire[idx]);
            if len == 0 {
                break;
            }
            let start = idx + 1;
            let end = start + len;
            if self.wire[start..end].iter().any(u8::is_ascii_uppercase) {
                return false;
            }
            idx = end;
        }
        true
    }

    /// Returns the `RFC 4034` §6.2 canonical uncompressed wire representation with all ASCII
    /// uppercase letters (`'A'..='Z'`) in labels converted to lowercase (`'a'..='z'`).
    #[must_use]
    pub fn canonical_wire(&self) -> Vec<u8> {
        let mut out = self.wire.to_vec();
        lowercase_wire_labels_in_place(&mut out);
        out
    }

    /// Returns a canonical ASCII-lowercased copy of this [`DnsName`] (inline for names `<= 64B`).
    #[must_use]
    pub fn to_canonical(&self) -> Self {
        let mut wire = self.wire.clone();
        lowercase_wire_labels_in_place(&mut wire);
        Self { wire }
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
        let rest = SmallVec::from_slice(&self.wire[1 + first_len..]);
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
        let mut wire = SmallVec::<[u8; INLINE_NAME_CAP]>::with_capacity(new_len);
        wire.push(len_byte);
        wire.extend_from_slice(label);
        wire.extend_from_slice(&self.wire);
        Ok(Self { wire })
    }

    /// Returns `true` if `self` is equal to `ancestor` or a strict subdomain of `ancestor`
    /// (ASCII-case-insensitive, `0` heap allocations).
    #[must_use]
    pub fn is_subdomain_of(&self, ancestor: &Self) -> bool {
        if ancestor.is_root() {
            return true;
        }
        if self.wire.len() < ancestor.wire.len() {
            return false;
        }
        let tail_start = self.wire.len() - ancestor.wire.len();
        // Verify `tail_start` lands cleanly on a label boundary in `self.wire`.
        let mut cursor = 0usize;
        while cursor < tail_start {
            let len = usize::from(self.wire[cursor]);
            if len == 0 {
                return false;
            }
            cursor += 1 + len;
        }
        if cursor != tail_start {
            return false;
        }
        wire_slices_eq_ignore_ascii_case(&self.wire[tail_start..], &ancestor.wire)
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

fn lowercase_wire_labels_in_place(wire: &mut [u8]) {
    let mut idx = 0;
    while idx < wire.len() {
        let len = usize::from(wire[idx]);
        if len == 0 {
            break;
        }
        let start = idx + 1;
        let end = start + len;
        for b in &mut wire[start..end] {
            *b = b.to_ascii_lowercase();
        }
        idx = end;
    }
}

fn wire_slices_eq_ignore_ascii_case(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut pos = 0usize;
    while pos < a.len() {
        let la = usize::from(a[pos]);
        let lb = usize::from(b[pos]);
        if la != lb {
            return false;
        }
        if la == 0 {
            return pos + 1 == a.len();
        }
        let start = pos + 1;
        let end = start + la;
        if !a[start..end].eq_ignore_ascii_case(&b[start..end]) {
            return false;
        }
        pos = end;
    }
    false
}

/// Advances `offset` to the parent domain suffix inside a validated uncompressed DNS wire slice
/// (`wire` ending with `0x00`), returning `None` once already at root (`0x00`).
#[must_use]
pub fn next_parent_wire_offset(wire: &[u8], offset: usize) -> Option<usize> {
    let len = usize::from(*wire.get(offset)?);
    if len == 0 {
        return None;
    }
    let next = offset + 1 + len;
    if next < wire.len() { Some(next) } else { None }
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
        wire_slices_eq_ignore_ascii_case(&self.wire, &other.wire)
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
    /// Compares two domain names in `RFC 4034` §6.1 canonical DNS name order (`0` heap allocations).
    fn cmp(&self, other: &Self) -> Ordering {
        // Max wire length is 255 bytes; each non-root label uses >= 2 bytes, so at most 127 labels.
        let mut a_offsets = [0u8; 128];
        let mut a_count = 0usize;
        let mut cur = 0usize;
        while cur < self.wire.len() && self.wire[cur] != 0 {
            #[allow(clippy::cast_possible_truncation)]
            {
                a_offsets[a_count] = cur as u8;
            }
            a_count += 1;
            cur += 1 + usize::from(self.wire[cur]);
        }

        let mut b_offsets = [0u8; 128];
        let mut b_count = 0usize;
        cur = 0;
        while cur < other.wire.len() && other.wire[cur] != 0 {
            #[allow(clippy::cast_possible_truncation)]
            {
                b_offsets[b_count] = cur as u8;
            }
            b_count += 1;
            cur += 1 + usize::from(other.wire[cur]);
        }

        let mut ai = a_count;
        let mut bi = b_count;
        loop {
            match (ai > 0, bi > 0) {
                (true, true) => {
                    ai -= 1;
                    bi -= 1;
                    let ao = usize::from(a_offsets[ai]);
                    let bo = usize::from(b_offsets[bi]);
                    let alen = usize::from(self.wire[ao]);
                    let blen = usize::from(other.wire[bo]);
                    let la = &self.wire[ao + 1..ao + 1 + alen];
                    let lb = &other.wire[bo + 1..bo + 1 + blen];
                    let min_len = la.len().min(lb.len());
                    for i in 0..min_len {
                        match la[i].to_ascii_lowercase().cmp(&lb[i].to_ascii_lowercase()) {
                            Ordering::Equal => {}
                            non_eq => return non_eq,
                        }
                    }
                    match la.len().cmp(&lb.len()) {
                        Ordering::Equal => {}
                        non_eq => return non_eq,
                    }
                }
                (false, false) => return Ordering::Equal,
                (false, true) => return Ordering::Less,
                (true, false) => return Ordering::Greater,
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
        let mut wire = SmallVec::<[u8; INLINE_NAME_CAP]>::with_capacity(bytes.len() + 2);
        let mut label_buf = [0u8; MAX_LABEL_LEN];
        let mut label_len = 0usize;
        let mut i = 0;

        while i < bytes.len() {
            match bytes[i] {
                b'.' => {
                    if label_len == 0 {
                        return Err(WireError::EmptyLabel);
                    }
                    let next_len = wire.len() + 1 + label_len + 1;
                    if next_len > MAX_NAME_WIRE_LEN {
                        return Err(WireError::NameTooLong { len: next_len });
                    }
                    let len_byte = u8::try_from(label_len)
                        .map_err(|_| WireError::LabelTooLong { len: label_len })?;
                    wire.push(len_byte);
                    wire.extend_from_slice(&label_buf[..label_len]);
                    label_len = 0;
                    i += 1;
                    if i == bytes.len() {
                        break;
                    }
                }
                b'\\' => {
                    i += 1;
                    if i >= bytes.len() {
                        return Err(WireError::InvalidEscape);
                    }
                    let octet = if i + 2 < bytes.len()
                        && bytes[i].is_ascii_digit()
                        && bytes[i + 1].is_ascii_digit()
                        && bytes[i + 2].is_ascii_digit()
                    {
                        let val = u16::from(bytes[i] - b'0') * 100
                            + u16::from(bytes[i + 1] - b'0') * 10
                            + u16::from(bytes[i + 2] - b'0');
                        let b = u8::try_from(val).map_err(|_| WireError::InvalidEscape)?;
                        i += 3;
                        b
                    } else {
                        let b = bytes[i];
                        i += 1;
                        b
                    };
                    if label_len >= MAX_LABEL_LEN {
                        return Err(WireError::LabelTooLong { len: label_len + 1 });
                    }
                    label_buf[label_len] = octet;
                    label_len += 1;
                }
                ch => {
                    if label_len >= MAX_LABEL_LEN {
                        return Err(WireError::LabelTooLong { len: label_len + 1 });
                    }
                    label_buf[label_len] = ch;
                    label_len += 1;
                    i += 1;
                }
            }
        }

        if label_len > 0 {
            let next_len = wire.len() + 1 + label_len + 1;
            if next_len > MAX_NAME_WIRE_LEN {
                return Err(WireError::NameTooLong { len: next_len });
            }
            let len_byte =
                u8::try_from(label_len).map_err(|_| WireError::LabelTooLong { len: label_len })?;
            wire.push(len_byte);
            wire.extend_from_slice(&label_buf[..label_len]);
        }

        wire.push(0);
        Ok(Self { wire })
    }
}

/// Decodes a possibly compressed DNS domain name starting at `offset` within `packet`.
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
    let mut wire = SmallVec::<[u8; INLINE_NAME_CAP]>::new();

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
    let mut wire = SmallVec::<[u8; INLINE_NAME_CAP]>::new();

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

#[derive(Debug, Clone, Copy, Default)]
struct CompressionSlot {
    buf_offset: u16,
    first_label_len: u8,
}

/// Zero-allocation stack-resident `RFC 1035` §4.1.4 name compression table.
#[derive(Debug, Clone, Copy)]
pub(crate) struct CompressionTable {
    slots: [CompressionSlot; MAX_COMPRESSION_SLOTS],
    len: usize,
}

impl Default for CompressionTable {
    fn default() -> Self {
        Self {
            slots: [CompressionSlot::default(); MAX_COMPRESSION_SLOTS],
            len: 0,
        }
    }
}

impl CompressionTable {
    /// Encodes `name` into `buf` using `RFC 1035` suffix compression with `0` heap allocations.
    pub(crate) fn write_compressed(&mut self, name: &DnsName, buf: &mut Vec<u8>) {
        if name.is_root() {
            buf.push(0);
            return;
        }

        let raw = name.as_wire();
        let mut wire_pos = 0usize;
        while wire_pos < raw.len() {
            let label_len_byte = raw[wire_pos];
            if label_len_byte == 0 {
                buf.push(0);
                return;
            }
            let suffix = &raw[wire_pos..];

            for i in 0..self.len {
                let slot = self.slots[i];
                if slot.first_label_len == label_len_byte
                    && matches_suffix_in_buf(suffix, buf, usize::from(slot.buf_offset))
                {
                    let word = 0xC000u16 | (slot.buf_offset & 0x3FFF);
                    buf.extend_from_slice(&word.to_be_bytes());
                    return;
                }
            }

            let current_buf_offset = buf.len();
            if self.len < MAX_COMPRESSION_SLOTS
                && current_buf_offset < 0x4000
                && let Ok(ptr) = u16::try_from(current_buf_offset)
            {
                self.slots[self.len] = CompressionSlot {
                    buf_offset: ptr,
                    first_label_len: label_len_byte,
                };
                self.len += 1;
            }

            let label_len = usize::from(label_len_byte);
            let next_pos = wire_pos + 1 + label_len;
            buf.extend_from_slice(&raw[wire_pos..next_pos]);
            wire_pos = next_pos;
        }
    }
}

fn matches_suffix_in_buf(suffix: &[u8], buf: &[u8], start_offset: usize) -> bool {
    let mut s_pos = 0usize;
    let mut b_pos = start_offset;
    let mut jumps = 0usize;

    loop {
        let Some(&s_len_byte) = suffix.get(s_pos) else {
            return false;
        };

        loop {
            let Some(&b_byte) = buf.get(b_pos) else {
                return false;
            };
            if (b_byte & 0xC0) == 0xC0 {
                let Some(&b2) = buf.get(b_pos + 1) else {
                    return false;
                };
                let target = (usize::from(b_byte & 0x3F) << 8) | usize::from(b2);
                jumps += 1;
                if target >= b_pos || jumps > MAX_COMPRESSION_JUMPS {
                    return false;
                }
                b_pos = target;
            } else {
                break;
            }
        }

        let Some(&b_len_byte) = buf.get(b_pos) else {
            return false;
        };
        if s_len_byte != b_len_byte {
            return false;
        }
        if s_len_byte == 0 {
            return true;
        }

        let label_len = usize::from(s_len_byte);
        let Some(s_label) = suffix.get(s_pos + 1..s_pos + 1 + label_len) else {
            return false;
        };
        let Some(b_label) = buf.get(b_pos + 1..b_pos + 1 + label_len) else {
            return false;
        };
        if !s_label.eq_ignore_ascii_case(b_label) {
            return false;
        }
        s_pos += 1 + label_len;
        b_pos += 1 + label_len;
    }
}

#[doc = "Resolve a DNS record target against its origin."]
#[doc = "# Errors"]
#[doc = "Returns an error for an empty or invalid target."]
pub fn parse_zone_target(raw: &str, origin: &DnsName) -> Result<DnsName, String> {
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

#[doc = "Expand a record owner within its authoritative zone."]
#[doc = "# Errors"]
#[doc = "Returns an error for invalid or out-of-zone owners."]
pub fn normalize_record_owner(raw_name: &str, origin: &DnsName) -> Result<DnsName, String> {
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
