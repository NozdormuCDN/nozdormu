//! Pure-Rust MaxMind `.mmdb` v2 binary reader.

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::Path;
use std::sync::Arc;

use crate::error::GeoError;
use crate::mmdb::types::{
    DATA_SEPARATOR_SIZE, DataType, GeoLocation, GeoLocationRef, MAX_CONTAINER_DEPTH,
    MAX_METADATA_SCAN_BYTES, MAX_POINTER_DEPTH, METADATA_MAGIC, MmdbMetadata, MmdbValue,
};

/// Pure-Rust reader for MaxMind `.mmdb` v2 binary databases.
///
/// Supports 24-bit, 28-bit, and 32-bit search tree records, IPv4 and IPv6 trees
/// (including `::/96` pre-scanning for fast IPv4 lookups in IPv6 trees), and
/// all MaxMind data section types including nested pointers (capped at 16 hops).
#[derive(Debug, Clone)]
pub struct MmdbReader {
    data: Arc<[u8]>,
    metadata: MmdbMetadata,
    node_byte_size: usize,
    data_section_start: usize,
    data_section_end: usize,
    ipv4_start_record: usize,
}

impl MmdbReader {
    /// Opens and parses an `.mmdb` v2 file from disk.
    ///
    /// # Errors
    ///
    /// Returns [`GeoError`] if the file cannot be read or contains invalid `MMDB` data.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, GeoError> {
        let bytes = std::fs::read(path)?;
        Self::from_bytes(Arc::from(bytes))
    }

    /// Parses an `.mmdb` v2 database from an in-memory shared byte buffer.
    ///
    /// Scans at most 128 KiB backwards from EOF to locate `\xab\xcd\xefMaxMind.com`,
    /// parses the metadata map, validates tree bounds, and pre-scans `::/96` for IPv6 trees.
    ///
    /// # Errors
    ///
    /// Returns [`GeoError`] if the metadata marker is missing, metadata fields are invalid,
    /// or the search tree / separator extends past the metadata marker.
    pub fn from_bytes(data: Arc<[u8]>) -> Result<Self, GeoError> {
        let scan_start = data.len().saturating_sub(MAX_METADATA_SCAN_BYTES);
        let rel_marker = data[scan_start..]
            .windows(METADATA_MAGIC.len())
            .rposition(|w| w == METADATA_MAGIC)
            .ok_or(GeoError::MissingMetadataMarker)?;
        let marker_offset = scan_start + rel_marker;
        let metadata_start = marker_offset + METADATA_MAGIC.len();

        let meta_decoder = SectionDecoder::new(&data, metadata_start, data.len());
        let mut meta_pos = metadata_start;
        let meta_value = meta_decoder.decode_value(&mut meta_pos, 0, 0)?;
        let metadata = parse_metadata(&meta_value)?;

        let node_byte_size = usize::from(metadata.record_size / 4);
        let search_tree_size =
            metadata
                .node_count
                .checked_mul(node_byte_size)
                .ok_or_else(|| {
                    GeoError::InvalidMetadata("node_count * node_byte_size overflow".to_owned())
                })?;
        let data_section_start = search_tree_size
            .checked_add(DATA_SEPARATOR_SIZE)
            .ok_or_else(|| {
                GeoError::InvalidMetadata("search_tree_size + separator overflow".to_owned())
            })?;

        if data_section_start > marker_offset {
            return Err(GeoError::TruncatedData {
                offset: marker_offset,
            });
        }

        let mut reader = Self {
            data,
            metadata,
            node_byte_size,
            data_section_start,
            data_section_end: marker_offset,
            ipv4_start_record: 0,
        };

        if reader.metadata.ip_version == 6 && reader.metadata.node_count > 0 {
            reader.ipv4_start_record = reader.prescan_ipv4_start_in_v6()?;
        }

        Ok(reader)
    }

    /// Returns parsed database metadata.
    #[must_use]
    pub fn metadata(&self) -> &MmdbMetadata {
        &self.metadata
    }

    /// Looks up structured geo-location and `ASN` attributes for `ip` with `0` heap allocations,
    /// borrowing strings directly from the `MMDB` byte buffer.
    ///
    /// # Errors
    ///
    /// Returns [`GeoError`] if the database contains corrupted records, truncated values,
    /// or cyclic pointers exceeding the 16-hop limit.
    pub fn lookup_ref(&self, ip: IpAddr) -> Result<Option<GeoLocationRef<'_>>, GeoError> {
        let Some(abs_offset) = self.lookup_data_offset(ip)? else {
            return Ok(None);
        };
        let decoder =
            SectionDecoder::new(&self.data, self.data_section_start, self.data_section_end);
        let mut pos = abs_offset;
        let loc = decoder.decode_geo_location(&mut pos, 0, 0)?;
        Ok(Some(loc))
    }

    /// Looks up structured geo-location and `ASN` attributes for `ip`.
    ///
    /// Returns `Ok(None)` when the IP address is not present in the database (or when
    /// looking up a pure IPv6 address in an `ip_version == 4` database).
    ///
    /// # Errors
    ///
    /// Returns [`GeoError`] if the database contains corrupted records, truncated values,
    /// or cyclic pointers exceeding the 16-hop limit.
    pub fn lookup(&self, ip: IpAddr) -> Result<Option<GeoLocation>, GeoError> {
        Ok(self.lookup_ref(ip)?.map(GeoLocationRef::to_owned_location))
    }

    /// Looks up the raw [`MmdbValue`] stored for `ip`.
    ///
    /// Primarily useful for inspecting custom `MMDB` schemas and validating all data types.
    ///
    /// # Errors
    ///
    /// Returns [`GeoError`] if the record or data section is malformed.
    pub fn lookup_value(&self, ip: IpAddr) -> Result<Option<MmdbValue>, GeoError> {
        let Some(abs_offset) = self.lookup_data_offset(ip)? else {
            return Ok(None);
        };
        let decoder =
            SectionDecoder::new(&self.data, self.data_section_start, self.data_section_end);
        let mut pos = abs_offset;
        let val = decoder.decode_value(&mut pos, 0, 0)?;
        Ok(Some(val))
    }

    fn prescan_ipv4_start_in_v6(&self) -> Result<usize, GeoError> {
        let mut record = 0usize;
        for _ in 0..96 {
            if record >= self.metadata.node_count {
                break;
            }
            record = self.read_node_record(record, false)?;
        }
        Ok(record)
    }

    fn lookup_data_offset(&self, ip: IpAddr) -> Result<Option<usize>, GeoError> {
        if self.metadata.node_count == 0 {
            return Ok(None);
        }

        match (self.metadata.ip_version, ip) {
            (4, IpAddr::V4(v4)) => self.walk_v4(0, v4),
            (4, IpAddr::V6(_)) => Ok(None),
            (6, IpAddr::V4(v4)) => self.walk_v4(self.ipv4_start_record, v4),
            (6, IpAddr::V6(v6)) => {
                if let Some(offset) = self.walk_v6(v6)? {
                    return Ok(Some(offset));
                }
                if let Some(v4) = v6.to_ipv4_mapped() {
                    return self.walk_v4(self.ipv4_start_record, v4);
                }
                Ok(None)
            }
            (v, _) => Err(GeoError::UnsupportedIpVersion(v)),
        }
    }

    fn walk_v4(&self, start_record: usize, addr: Ipv4Addr) -> Result<Option<usize>, GeoError> {
        let mut record = start_record;
        if record >= self.metadata.node_count {
            return self.resolve_terminal_record(record);
        }

        let bits = u32::from(addr);
        for shift in (0..32).rev() {
            let bit = ((bits >> shift) & 1) != 0;
            record = self.read_node_record(record, bit)?;
            if record >= self.metadata.node_count {
                return self.resolve_terminal_record(record);
            }
        }
        Ok(None)
    }

    fn walk_v6(&self, addr: Ipv6Addr) -> Result<Option<usize>, GeoError> {
        let mut record = 0usize;
        let bits = u128::from(addr);
        for shift in (0..128).rev() {
            let bit = ((bits >> shift) & 1) != 0;
            record = self.read_node_record(record, bit)?;
            if record >= self.metadata.node_count {
                return self.resolve_terminal_record(record);
            }
        }
        Ok(None)
    }

    fn resolve_terminal_record(&self, record: usize) -> Result<Option<usize>, GeoError> {
        let node_count = self.metadata.node_count;
        if record == node_count {
            return Ok(None);
        }
        let min_data_record = node_count
            .checked_add(DATA_SEPARATOR_SIZE)
            .ok_or(GeoError::InvalidTreeRecord { record, node_count })?;
        if record < min_data_record {
            return Err(GeoError::InvalidTreeRecord { record, node_count });
        }
        let rel_offset = record - min_data_record;
        let abs_offset = self
            .data_section_start
            .checked_add(rel_offset)
            .ok_or(GeoError::InvalidTreeRecord { record, node_count })?;
        if abs_offset >= self.data_section_end {
            return Err(GeoError::InvalidTreeRecord { record, node_count });
        }
        Ok(Some(abs_offset))
    }

    fn read_node_record(&self, node_idx: usize, right_branch: bool) -> Result<usize, GeoError> {
        let offset = node_idx
            .checked_mul(self.node_byte_size)
            .ok_or(GeoError::TruncatedData { offset: usize::MAX })?;
        let end = offset
            .checked_add(self.node_byte_size)
            .ok_or(GeoError::TruncatedData { offset })?;
        let node = self
            .data
            .get(offset..end)
            .ok_or(GeoError::TruncatedData { offset })?;

        let record = match self.metadata.record_size {
            24 => {
                let s = if right_branch { 3 } else { 0 };
                (usize::from(node[s]) << 16)
                    | (usize::from(node[s + 1]) << 8)
                    | usize::from(node[s + 2])
            }
            28 => {
                if right_branch {
                    (usize::from(node[3] & 0x0F) << 24)
                        | (usize::from(node[4]) << 16)
                        | (usize::from(node[5]) << 8)
                        | usize::from(node[6])
                } else {
                    (usize::from(node[3] & 0xF0) << 20)
                        | (usize::from(node[0]) << 16)
                        | (usize::from(node[1]) << 8)
                        | usize::from(node[2])
                }
            }
            32 => {
                let s = if right_branch { 4 } else { 0 };
                let raw = u32::from_be_bytes([node[s], node[s + 1], node[s + 2], node[s + 3]]);
                usize::try_from(raw).map_err(|_| GeoError::InvalidTreeRecord {
                    record: usize::MAX,
                    node_count: self.metadata.node_count,
                })?
            }
            other => return Err(GeoError::UnsupportedRecordSize(other)),
        };

        Ok(record)
    }
}

enum DecodedHeader {
    Pointer { target_abs: usize },
    Value { data_type: DataType, size: usize },
}

struct SectionDecoder<'a> {
    data: &'a [u8],
    base_offset: usize,
    end_offset: usize,
}

impl<'a> SectionDecoder<'a> {
    const fn new(data: &'a [u8], base_offset: usize, end_offset: usize) -> Self {
        Self {
            data,
            base_offset,
            end_offset,
        }
    }

    fn read_u8(&self, pos: &mut usize) -> Result<u8, GeoError> {
        if *pos >= self.end_offset {
            return Err(GeoError::TruncatedData { offset: *pos });
        }
        let byte = *self
            .data
            .get(*pos)
            .ok_or(GeoError::TruncatedData { offset: *pos })?;
        *pos += 1;
        Ok(byte)
    }

    fn read_slice(&self, pos: &mut usize, len: usize) -> Result<&'a [u8], GeoError> {
        let end = pos
            .checked_add(len)
            .ok_or(GeoError::TruncatedData { offset: *pos })?;
        if end > self.end_offset {
            return Err(GeoError::TruncatedData { offset: *pos });
        }
        let slice = self
            .data
            .get(*pos..end)
            .ok_or(GeoError::TruncatedData { offset: *pos })?;
        *pos = end;
        Ok(slice)
    }

    fn read_header(&self, pos: &mut usize) -> Result<DecodedHeader, GeoError> {
        let ctrl = self.read_u8(pos)?;
        let raw_type = ctrl >> 5;

        if raw_type == 1 {
            let pointer_size = (ctrl >> 3) & 0x03;
            let high = usize::from(ctrl & 0x07);
            let rel_offset = match pointer_size {
                0 => {
                    let b1 = usize::from(self.read_u8(pos)?);
                    (high << 8) | b1
                }
                1 => {
                    let b1 = usize::from(self.read_u8(pos)?);
                    let b2 = usize::from(self.read_u8(pos)?);
                    ((high << 16) | (b1 << 8) | b2) + 2048
                }
                2 => {
                    let b1 = usize::from(self.read_u8(pos)?);
                    let b2 = usize::from(self.read_u8(pos)?);
                    let b3 = usize::from(self.read_u8(pos)?);
                    ((high << 24) | (b1 << 16) | (b2 << 8) | b3) + 526_336
                }
                _ => {
                    let b = self.read_slice(pos, 4)?;
                    let val = u32::from_be_bytes([b[0], b[1], b[2], b[3]]);
                    usize::try_from(val).map_err(|_| GeoError::TruncatedData { offset: *pos })?
                }
            };
            let target_abs = self
                .base_offset
                .checked_add(rel_offset)
                .ok_or(GeoError::TruncatedData { offset: *pos })?;
            if target_abs < self.base_offset || target_abs >= self.end_offset {
                return Err(GeoError::TruncatedData { offset: target_abs });
            }
            return Ok(DecodedHeader::Pointer { target_abs });
        }

        let actual_type = if raw_type == 0 {
            let ext = self.read_u8(pos)?;
            7u8.saturating_add(ext)
        } else {
            raw_type
        };

        let data_type =
            DataType::from_raw(actual_type).ok_or(GeoError::InvalidDataType(actual_type))?;
        if matches!(
            data_type,
            DataType::DataCacheContainer | DataType::EndMarker
        ) {
            return Err(GeoError::InvalidDataType(actual_type));
        }

        let size_bits = ctrl & 0x1F;
        let size = match size_bits {
            0..=28 => usize::from(size_bits),
            29 => 29 + usize::from(self.read_u8(pos)?),
            30 => {
                let b = self.read_slice(pos, 2)?;
                285 + usize::from(u16::from_be_bytes([b[0], b[1]]))
            }
            _ => {
                let b = self.read_slice(pos, 3)?;
                65_821 + ((usize::from(b[0]) << 16) | (usize::from(b[1]) << 8) | usize::from(b[2]))
            }
        };

        Ok(DecodedHeader::Value { data_type, size })
    }

    fn decode_value(
        &self,
        pos: &mut usize,
        pointer_depth: usize,
        container_depth: usize,
    ) -> Result<MmdbValue, GeoError> {
        if container_depth >= MAX_CONTAINER_DEPTH {
            return Err(GeoError::PointerDepthExceeded);
        }

        match self.read_header(pos)? {
            DecodedHeader::Pointer { target_abs } => {
                if pointer_depth >= MAX_POINTER_DEPTH {
                    return Err(GeoError::PointerDepthExceeded);
                }
                let mut target_pos = target_abs;
                self.decode_value(&mut target_pos, pointer_depth + 1, container_depth + 1)
            }
            DecodedHeader::Value { data_type, size } => {
                self.decode_inline_value(pos, data_type, size, container_depth)
            }
        }
    }

    fn read_padded_be<const N: usize>(
        &self,
        pos: &mut usize,
        size: usize,
        data_type: DataType,
    ) -> Result<[u8; N], GeoError> {
        if size > N {
            return Err(GeoError::InvalidDataType(data_type as u8));
        }
        let b = self.read_slice(pos, size)?;
        let mut buf = [0u8; N];
        buf[N - size..].copy_from_slice(b);
        Ok(buf)
    }

    fn decode_inline_value(
        &self,
        pos: &mut usize,
        data_type: DataType,
        size: usize,
        container_depth: usize,
    ) -> Result<MmdbValue, GeoError> {
        match data_type {
            DataType::Utf8String => {
                let bytes = self.read_slice(pos, size)?;
                Ok(MmdbValue::Utf8String(
                    std::str::from_utf8(bytes)?.to_owned(),
                ))
            }
            DataType::Double => {
                if size != 8 {
                    return Err(GeoError::InvalidDataType(DataType::Double as u8));
                }
                let b = self.read_slice(pos, 8)?;
                Ok(MmdbValue::Double(f64::from_be_bytes([
                    b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
                ])))
            }
            DataType::Float => {
                if size != 4 {
                    return Err(GeoError::InvalidDataType(DataType::Float as u8));
                }
                let b = self.read_slice(pos, 4)?;
                Ok(MmdbValue::Float(f32::from_be_bytes([
                    b[0], b[1], b[2], b[3],
                ])))
            }
            DataType::Bytes => Ok(MmdbValue::Bytes(self.read_slice(pos, size)?.to_vec())),
            DataType::Uint16 => Ok(MmdbValue::Uint16(u16::from_be_bytes(
                self.read_padded_be(pos, size, data_type)?,
            ))),
            DataType::Uint32 => Ok(MmdbValue::Uint32(u32::from_be_bytes(
                self.read_padded_be(pos, size, data_type)?,
            ))),
            DataType::Int32 => Ok(MmdbValue::Int32(i32::from_be_bytes(
                self.read_padded_be(pos, size, data_type)?,
            ))),
            DataType::Uint64 => Ok(MmdbValue::Uint64(u64::from_be_bytes(
                self.read_padded_be(pos, size, data_type)?,
            ))),
            DataType::Uint128 => Ok(MmdbValue::Uint128(u128::from_be_bytes(
                self.read_padded_be(pos, size, data_type)?,
            ))),
            DataType::Boolean => match size {
                0 => Ok(MmdbValue::Boolean(false)),
                1 => Ok(MmdbValue::Boolean(true)),
                _ => Err(GeoError::InvalidDataType(DataType::Boolean as u8)),
            },
            DataType::Map => {
                let remaining = self.end_offset.saturating_sub(*pos);
                if size.saturating_mul(2) > remaining {
                    return Err(GeoError::TruncatedData { offset: *pos });
                }
                let mut map = BTreeMap::new();
                for _ in 0..size {
                    let key = self.decode_str(pos, 0, container_depth + 1)?.to_owned();
                    let val = self.decode_value(pos, 0, container_depth + 1)?;
                    map.insert(key, val);
                }
                Ok(MmdbValue::Map(map))
            }
            DataType::Array => {
                let remaining = self.end_offset.saturating_sub(*pos);
                if size > remaining {
                    return Err(GeoError::TruncatedData { offset: *pos });
                }
                let mut arr = Vec::with_capacity(size.min(1024));
                for _ in 0..size {
                    arr.push(self.decode_value(pos, 0, container_depth + 1)?);
                }
                Ok(MmdbValue::Array(arr))
            }
            DataType::Extended
            | DataType::Pointer
            | DataType::DataCacheContainer
            | DataType::EndMarker => Err(GeoError::InvalidDataType(data_type as u8)),
        }
    }

    fn decode_str(
        &self,
        pos: &mut usize,
        pointer_depth: usize,
        container_depth: usize,
    ) -> Result<&'a str, GeoError> {
        if container_depth >= MAX_CONTAINER_DEPTH {
            return Err(GeoError::PointerDepthExceeded);
        }
        match self.read_header(pos)? {
            DecodedHeader::Pointer { target_abs } => {
                if pointer_depth >= MAX_POINTER_DEPTH {
                    return Err(GeoError::PointerDepthExceeded);
                }
                let mut target_pos = target_abs;
                self.decode_str(&mut target_pos, pointer_depth + 1, container_depth + 1)
            }
            DecodedHeader::Value {
                data_type: DataType::Utf8String,
                size,
            } => {
                let bytes = self.read_slice(pos, size)?;
                Ok(std::str::from_utf8(bytes)?)
            }
            DecodedHeader::Value { data_type, .. } => {
                Err(GeoError::InvalidDataType(data_type as u8))
            }
        }
    }

    fn decode_opt_str_ref(
        &self,
        pos: &mut usize,
        pointer_depth: usize,
        container_depth: usize,
    ) -> Result<Option<&'a str>, GeoError> {
        if container_depth >= MAX_CONTAINER_DEPTH {
            return Err(GeoError::PointerDepthExceeded);
        }
        match self.read_header(pos)? {
            DecodedHeader::Pointer { target_abs } => {
                if pointer_depth >= MAX_POINTER_DEPTH {
                    return Err(GeoError::PointerDepthExceeded);
                }
                let mut target_pos = target_abs;
                self.decode_opt_str_ref(&mut target_pos, pointer_depth + 1, container_depth + 1)
            }
            DecodedHeader::Value {
                data_type: DataType::Utf8String,
                size,
            } => {
                let bytes = self.read_slice(pos, size)?;
                Ok(Some(std::str::from_utf8(bytes)?))
            }
            DecodedHeader::Value { data_type, size } => {
                self.skip_inline_payload(pos, data_type, size, container_depth + 1)?;
                Ok(None)
            }
        }
    }

    fn decode_opt_f64(
        &self,
        pos: &mut usize,
        pointer_depth: usize,
        container_depth: usize,
    ) -> Result<Option<f64>, GeoError> {
        if container_depth >= MAX_CONTAINER_DEPTH {
            return Err(GeoError::PointerDepthExceeded);
        }
        match self.read_header(pos)? {
            DecodedHeader::Pointer { target_abs } => {
                if pointer_depth >= MAX_POINTER_DEPTH {
                    return Err(GeoError::PointerDepthExceeded);
                }
                let mut target_pos = target_abs;
                self.decode_opt_f64(&mut target_pos, pointer_depth + 1, container_depth + 1)
            }
            DecodedHeader::Value {
                data_type: DataType::Double,
                size,
            } => {
                if size != 8 {
                    return Err(GeoError::InvalidDataType(DataType::Double as u8));
                }
                let b = self.read_slice(pos, 8)?;
                Ok(Some(f64::from_be_bytes([
                    b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
                ])))
            }
            DecodedHeader::Value {
                data_type: DataType::Float,
                size,
            } => {
                if size != 4 {
                    return Err(GeoError::InvalidDataType(DataType::Float as u8));
                }
                let b = self.read_slice(pos, 4)?;
                Ok(Some(f64::from(f32::from_be_bytes([
                    b[0], b[1], b[2], b[3],
                ]))))
            }
            DecodedHeader::Value { data_type, size } => {
                self.skip_inline_payload(pos, data_type, size, container_depth + 1)?;
                Ok(None)
            }
        }
    }

    fn decode_opt_u32(
        &self,
        pos: &mut usize,
        pointer_depth: usize,
        container_depth: usize,
    ) -> Result<Option<u32>, GeoError> {
        if container_depth >= MAX_CONTAINER_DEPTH {
            return Err(GeoError::PointerDepthExceeded);
        }
        match self.read_header(pos)? {
            DecodedHeader::Pointer { target_abs } => {
                if pointer_depth >= MAX_POINTER_DEPTH {
                    return Err(GeoError::PointerDepthExceeded);
                }
                let mut target_pos = target_abs;
                self.decode_opt_u32(&mut target_pos, pointer_depth + 1, container_depth + 1)
            }
            DecodedHeader::Value {
                data_type: DataType::Uint16,
                size,
            } => {
                if size > 2 {
                    return Err(GeoError::InvalidDataType(DataType::Uint16 as u8));
                }
                let b = self.read_slice(pos, size)?;
                let mut buf = [0u8; 2];
                buf[2 - size..].copy_from_slice(b);
                Ok(Some(u32::from(u16::from_be_bytes(buf))))
            }
            DecodedHeader::Value {
                data_type: DataType::Uint32,
                size,
            } => {
                if size > 4 {
                    return Err(GeoError::InvalidDataType(DataType::Uint32 as u8));
                }
                let b = self.read_slice(pos, size)?;
                let mut buf = [0u8; 4];
                buf[4 - size..].copy_from_slice(b);
                Ok(Some(u32::from_be_bytes(buf)))
            }
            DecodedHeader::Value {
                data_type: DataType::Uint64,
                size,
            } => {
                if size > 8 {
                    return Err(GeoError::InvalidDataType(DataType::Uint64 as u8));
                }
                let b = self.read_slice(pos, size)?;
                let mut buf = [0u8; 8];
                buf[8 - size..].copy_from_slice(b);
                Ok(u32::try_from(u64::from_be_bytes(buf)).ok())
            }
            DecodedHeader::Value { data_type, size } => {
                self.skip_inline_payload(pos, data_type, size, container_depth + 1)?;
                Ok(None)
            }
        }
    }

    fn skip_value(&self, pos: &mut usize, container_depth: usize) -> Result<(), GeoError> {
        if container_depth >= MAX_CONTAINER_DEPTH {
            return Err(GeoError::PointerDepthExceeded);
        }
        match self.read_header(pos)? {
            DecodedHeader::Pointer { .. } => Ok(()),
            DecodedHeader::Value { data_type, size } => {
                self.skip_inline_payload(pos, data_type, size, container_depth)
            }
        }
    }

    fn skip_inline_payload(
        &self,
        pos: &mut usize,
        data_type: DataType,
        size: usize,
        container_depth: usize,
    ) -> Result<(), GeoError> {
        if container_depth >= MAX_CONTAINER_DEPTH {
            return Err(GeoError::PointerDepthExceeded);
        }
        match data_type {
            DataType::Boolean => {
                if size > 1 {
                    return Err(GeoError::InvalidDataType(DataType::Boolean as u8));
                }
                Ok(())
            }
            DataType::Map => {
                let remaining = self.end_offset.saturating_sub(*pos);
                if size.saturating_mul(2) > remaining {
                    return Err(GeoError::TruncatedData { offset: *pos });
                }
                for _ in 0..size {
                    self.skip_value(pos, container_depth + 1)?;
                    self.skip_value(pos, container_depth + 1)?;
                }
                Ok(())
            }
            DataType::Array => {
                let remaining = self.end_offset.saturating_sub(*pos);
                if size > remaining {
                    return Err(GeoError::TruncatedData { offset: *pos });
                }
                for _ in 0..size {
                    self.skip_value(pos, container_depth + 1)?;
                }
                Ok(())
            }
            DataType::Utf8String
            | DataType::Double
            | DataType::Bytes
            | DataType::Uint16
            | DataType::Uint32
            | DataType::Int32
            | DataType::Uint64
            | DataType::Uint128
            | DataType::Float => {
                let _ = self.read_slice(pos, size)?;
                Ok(())
            }
            DataType::Extended
            | DataType::Pointer
            | DataType::DataCacheContainer
            | DataType::EndMarker => Err(GeoError::InvalidDataType(data_type as u8)),
        }
    }

    fn decode_geo_location(
        &self,
        pos: &mut usize,
        pointer_depth: usize,
        container_depth: usize,
    ) -> Result<GeoLocationRef<'a>, GeoError> {
        if container_depth >= MAX_CONTAINER_DEPTH {
            return Err(GeoError::PointerDepthExceeded);
        }
        match self.read_header(pos)? {
            DecodedHeader::Pointer { target_abs } => {
                if pointer_depth >= MAX_POINTER_DEPTH {
                    return Err(GeoError::PointerDepthExceeded);
                }
                let mut target_pos = target_abs;
                self.decode_geo_location(&mut target_pos, pointer_depth + 1, container_depth + 1)
            }
            DecodedHeader::Value {
                data_type: DataType::Map,
                size,
            } => {
                let remaining = self.end_offset.saturating_sub(*pos);
                if size.saturating_mul(2) > remaining {
                    return Err(GeoError::TruncatedData { offset: *pos });
                }
                let mut loc = GeoLocationRef::default();
                for _ in 0..size {
                    let key = self.decode_str(pos, 0, container_depth + 1)?;
                    match key {
                        "country" => {
                            loc.country = self.decode_iso_code_map(pos, 0, container_depth + 1)?;
                        }
                        "subdivisions" => {
                            loc.region =
                                self.decode_first_subdivision_iso(pos, 0, container_depth + 1)?;
                        }
                        "city" => {
                            loc.city = self.decode_city_en_name(pos, 0, container_depth + 1)?;
                        }
                        "location" => {
                            let (lat, lon) =
                                self.decode_location_coords(pos, 0, container_depth + 1)?;
                            if lat.is_some() {
                                loc.latitude = lat;
                            }
                            if lon.is_some() {
                                loc.longitude = lon;
                            }
                        }
                        "autonomous_system_number" => {
                            loc.asn = self.decode_opt_u32(pos, 0, container_depth + 1)?;
                        }
                        "autonomous_system_organization" => {
                            loc.as_org = self.decode_opt_str_ref(pos, 0, container_depth + 1)?;
                        }
                        _ => {
                            self.skip_value(pos, container_depth + 1)?;
                        }
                    }
                }
                Ok(loc)
            }
            DecodedHeader::Value { data_type, size } => {
                self.skip_inline_payload(pos, data_type, size, container_depth + 1)?;
                Ok(GeoLocationRef::default())
            }
        }
    }

    fn decode_iso_code_map(
        &self,
        pos: &mut usize,
        pointer_depth: usize,
        container_depth: usize,
    ) -> Result<Option<&'a str>, GeoError> {
        if container_depth >= MAX_CONTAINER_DEPTH {
            return Err(GeoError::PointerDepthExceeded);
        }
        match self.read_header(pos)? {
            DecodedHeader::Pointer { target_abs } => {
                if pointer_depth >= MAX_POINTER_DEPTH {
                    return Err(GeoError::PointerDepthExceeded);
                }
                let mut target_pos = target_abs;
                self.decode_iso_code_map(&mut target_pos, pointer_depth + 1, container_depth + 1)
            }
            DecodedHeader::Value {
                data_type: DataType::Map,
                size,
            } => {
                let remaining = self.end_offset.saturating_sub(*pos);
                if size.saturating_mul(2) > remaining {
                    return Err(GeoError::TruncatedData { offset: *pos });
                }
                let mut iso = None;
                for _ in 0..size {
                    let key = self.decode_str(pos, 0, container_depth + 1)?;
                    if key == "iso_code" {
                        iso = self.decode_opt_str_ref(pos, 0, container_depth + 1)?;
                    } else {
                        self.skip_value(pos, container_depth + 1)?;
                    }
                }
                Ok(iso)
            }
            DecodedHeader::Value { data_type, size } => {
                self.skip_inline_payload(pos, data_type, size, container_depth + 1)?;
                Ok(None)
            }
        }
    }

    fn decode_first_subdivision_iso(
        &self,
        pos: &mut usize,
        pointer_depth: usize,
        container_depth: usize,
    ) -> Result<Option<&'a str>, GeoError> {
        if container_depth >= MAX_CONTAINER_DEPTH {
            return Err(GeoError::PointerDepthExceeded);
        }
        match self.read_header(pos)? {
            DecodedHeader::Pointer { target_abs } => {
                if pointer_depth >= MAX_POINTER_DEPTH {
                    return Err(GeoError::PointerDepthExceeded);
                }
                let mut target_pos = target_abs;
                self.decode_first_subdivision_iso(
                    &mut target_pos,
                    pointer_depth + 1,
                    container_depth + 1,
                )
            }
            DecodedHeader::Value {
                data_type: DataType::Array,
                size,
            } => {
                let remaining = self.end_offset.saturating_sub(*pos);
                if size > remaining {
                    return Err(GeoError::TruncatedData { offset: *pos });
                }
                let mut iso = None;
                for idx in 0..size {
                    if idx == 0 {
                        iso = self.decode_iso_code_map(pos, 0, container_depth + 1)?;
                    } else {
                        self.skip_value(pos, container_depth + 1)?;
                    }
                }
                Ok(iso)
            }
            DecodedHeader::Value { data_type, size } => {
                self.skip_inline_payload(pos, data_type, size, container_depth + 1)?;
                Ok(None)
            }
        }
    }

    fn decode_city_en_name(
        &self,
        pos: &mut usize,
        pointer_depth: usize,
        container_depth: usize,
    ) -> Result<Option<&'a str>, GeoError> {
        if container_depth >= MAX_CONTAINER_DEPTH {
            return Err(GeoError::PointerDepthExceeded);
        }
        match self.read_header(pos)? {
            DecodedHeader::Pointer { target_abs } => {
                if pointer_depth >= MAX_POINTER_DEPTH {
                    return Err(GeoError::PointerDepthExceeded);
                }
                let mut target_pos = target_abs;
                self.decode_city_en_name(&mut target_pos, pointer_depth + 1, container_depth + 1)
            }
            DecodedHeader::Value {
                data_type: DataType::Map,
                size,
            } => {
                let remaining = self.end_offset.saturating_sub(*pos);
                if size.saturating_mul(2) > remaining {
                    return Err(GeoError::TruncatedData { offset: *pos });
                }
                let mut en_name = None;
                for _ in 0..size {
                    let key = self.decode_str(pos, 0, container_depth + 1)?;
                    if key == "names" {
                        en_name = self.decode_names_en_map(pos, 0, container_depth + 1)?;
                    } else {
                        self.skip_value(pos, container_depth + 1)?;
                    }
                }
                Ok(en_name)
            }
            DecodedHeader::Value { data_type, size } => {
                self.skip_inline_payload(pos, data_type, size, container_depth + 1)?;
                Ok(None)
            }
        }
    }

    fn decode_names_en_map(
        &self,
        pos: &mut usize,
        pointer_depth: usize,
        container_depth: usize,
    ) -> Result<Option<&'a str>, GeoError> {
        if container_depth >= MAX_CONTAINER_DEPTH {
            return Err(GeoError::PointerDepthExceeded);
        }
        match self.read_header(pos)? {
            DecodedHeader::Pointer { target_abs } => {
                if pointer_depth >= MAX_POINTER_DEPTH {
                    return Err(GeoError::PointerDepthExceeded);
                }
                let mut target_pos = target_abs;
                self.decode_names_en_map(&mut target_pos, pointer_depth + 1, container_depth + 1)
            }
            DecodedHeader::Value {
                data_type: DataType::Map,
                size,
            } => {
                let remaining = self.end_offset.saturating_sub(*pos);
                if size.saturating_mul(2) > remaining {
                    return Err(GeoError::TruncatedData { offset: *pos });
                }
                let mut en = None;
                for _ in 0..size {
                    let key = self.decode_str(pos, 0, container_depth + 1)?;
                    if key == "en" {
                        en = self.decode_opt_str_ref(pos, 0, container_depth + 1)?;
                    } else {
                        self.skip_value(pos, container_depth + 1)?;
                    }
                }
                Ok(en)
            }
            DecodedHeader::Value { data_type, size } => {
                self.skip_inline_payload(pos, data_type, size, container_depth + 1)?;
                Ok(None)
            }
        }
    }

    fn decode_location_coords(
        &self,
        pos: &mut usize,
        pointer_depth: usize,
        container_depth: usize,
    ) -> Result<(Option<f64>, Option<f64>), GeoError> {
        if container_depth >= MAX_CONTAINER_DEPTH {
            return Err(GeoError::PointerDepthExceeded);
        }
        match self.read_header(pos)? {
            DecodedHeader::Pointer { target_abs } => {
                if pointer_depth >= MAX_POINTER_DEPTH {
                    return Err(GeoError::PointerDepthExceeded);
                }
                let mut target_pos = target_abs;
                self.decode_location_coords(&mut target_pos, pointer_depth + 1, container_depth + 1)
            }
            DecodedHeader::Value {
                data_type: DataType::Map,
                size,
            } => {
                let remaining = self.end_offset.saturating_sub(*pos);
                if size.saturating_mul(2) > remaining {
                    return Err(GeoError::TruncatedData { offset: *pos });
                }
                let mut lat = None;
                let mut lon = None;
                for _ in 0..size {
                    let key = self.decode_str(pos, 0, container_depth + 1)?;
                    match key {
                        "latitude" => lat = self.decode_opt_f64(pos, 0, container_depth + 1)?,
                        "longitude" => lon = self.decode_opt_f64(pos, 0, container_depth + 1)?,
                        _ => self.skip_value(pos, container_depth + 1)?,
                    }
                }
                Ok((lat, lon))
            }
            DecodedHeader::Value { data_type, size } => {
                self.skip_inline_payload(pos, data_type, size, container_depth + 1)?;
                Ok((None, None))
            }
        }
    }
}

fn parse_metadata(value: &MmdbValue) -> Result<MmdbMetadata, GeoError> {
    let MmdbValue::Map(map) = value else {
        return Err(GeoError::InvalidMetadata(
            "metadata root must be a map".to_owned(),
        ));
    };

    let node_count_u64 = map
        .get("node_count")
        .and_then(MmdbValue::as_u64)
        .ok_or_else(|| GeoError::InvalidMetadata("missing or invalid node_count".to_owned()))?;
    let node_count = usize::try_from(node_count_u64)
        .map_err(|_| GeoError::InvalidMetadata("node_count exceeds usize".to_owned()))?;

    let record_size = map
        .get("record_size")
        .and_then(MmdbValue::as_u16)
        .ok_or_else(|| GeoError::InvalidMetadata("missing or invalid record_size".to_owned()))?;
    if !matches!(record_size, 24 | 28 | 32) {
        return Err(GeoError::UnsupportedRecordSize(record_size));
    }

    let ip_version = map
        .get("ip_version")
        .and_then(MmdbValue::as_u16)
        .ok_or_else(|| GeoError::InvalidMetadata("missing or invalid ip_version".to_owned()))?;
    if !matches!(ip_version, 4 | 6) {
        return Err(GeoError::UnsupportedIpVersion(ip_version));
    }

    let database_type = map
        .get("database_type")
        .and_then(MmdbValue::as_str)
        .unwrap_or_default()
        .to_owned();

    let build_epoch = map
        .get("build_epoch")
        .and_then(MmdbValue::as_u64)
        .unwrap_or(0);

    let binary_format_major_version = map
        .get("binary_format_major_version")
        .and_then(MmdbValue::as_u16)
        .unwrap_or(2);
    let binary_format_minor_version = map
        .get("binary_format_minor_version")
        .and_then(MmdbValue::as_u16)
        .unwrap_or(0);

    let languages = match map.get("languages") {
        Some(MmdbValue::Array(items)) => items
            .iter()
            .filter_map(MmdbValue::as_str)
            .map(ToOwned::to_owned)
            .collect(),
        _ => Vec::new(),
    };

    let mut description = BTreeMap::new();
    if let Some(MmdbValue::Map(desc_map)) = map.get("description") {
        for (k, v) in desc_map {
            if let Some(s) = v.as_str() {
                description.insert(k.clone(), s.to_owned());
            }
        }
    }

    Ok(MmdbMetadata {
        node_count,
        record_size,
        ip_version,
        database_type,
        build_epoch,
        binary_format_major_version,
        binary_format_minor_version,
        languages,
        description,
    })
}
