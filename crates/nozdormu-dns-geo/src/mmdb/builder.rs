//! Deterministic pure-Rust MaxMind `.mmdb` v2 binary builder.

use std::collections::BTreeMap;
use std::net::{Ipv4Addr, Ipv6Addr};

use crate::cidr::IpPrefix;
use crate::error::GeoError;
use crate::mmdb::types::{DATA_SEPARATOR_SIZE, DataType, METADATA_MAGIC, MmdbEntry, MmdbValue};

/// Deterministic builder for MaxMind `.mmdb` v2 binary databases.
///
/// Produces bit-for-bit reproducible `.mmdb` v2 files supporting `24`, `28`, and `32`-bit
/// search tree records, IPv4 and IPv6 trees, data deduplication, and MaxMind pointer encoding.
#[derive(Debug, Clone)]
pub struct MmdbBuilder {
    ip_version: u16,
    record_size: u16,
    database_type: String,
    build_epoch: u64,
    languages: Vec<String>,
    description: BTreeMap<String, String>,
    entries: Vec<(IpPrefix, MmdbEntry)>,
}

impl Default for MmdbBuilder {
    fn default() -> Self {
        let mut description = BTreeMap::new();
        description.insert("en".to_owned(), "NozdormuCDN deterministic MMDB".to_owned());
        Self {
            ip_version: 6,
            record_size: 24,
            database_type: "Nozdormu-GeoIP2-City".to_owned(),
            build_epoch: 0,
            languages: vec!["en".to_owned()],
            description,
            entries: Vec::new(),
        }
    }
}

impl MmdbBuilder {
    /// Creates a new [`MmdbBuilder`] defaulting to `ip_version = 6` and `record_size = 24`.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Configures the database IP version (`4` or `6`).
    ///
    /// # Errors
    ///
    /// Returns [`GeoError::UnsupportedIpVersion`] if `ip_version` is not `4` or `6`.
    pub fn with_ip_version(mut self, ip_version: u16) -> Result<Self, GeoError> {
        if !matches!(ip_version, 4 | 6) {
            return Err(GeoError::UnsupportedIpVersion(ip_version));
        }
        self.ip_version = ip_version;
        Ok(self)
    }

    /// Configures the search tree record bit width (`24`, `28`, or `32`).
    ///
    /// # Errors
    ///
    /// Returns [`GeoError::UnsupportedRecordSize`] if `record_size` is not `24`, `28`, or `32`.
    pub fn with_record_size(mut self, record_size: u16) -> Result<Self, GeoError> {
        if !matches!(record_size, 24 | 28 | 32) {
            return Err(GeoError::UnsupportedRecordSize(record_size));
        }
        self.record_size = record_size;
        Ok(self)
    }

    /// Sets the `database_type` metadata field.
    #[must_use]
    pub fn with_database_type(mut self, database_type: impl Into<String>) -> Self {
        self.database_type = database_type.into();
        self
    }

    /// Sets the `build_epoch` metadata field (Unix seconds).
    #[must_use]
    pub const fn with_build_epoch(mut self, build_epoch: u64) -> Self {
        self.build_epoch = build_epoch;
        self
    }

    /// Appends a language tag to the metadata `languages` array if not already present.
    #[must_use]
    pub fn with_language(mut self, language: impl Into<String>) -> Self {
        let lang = language.into();
        if !self.languages.contains(&lang) {
            self.languages.push(lang);
        }
        self
    }

    /// Inserts or updates a localized database description in metadata.
    #[must_use]
    pub fn with_description(
        mut self,
        language: impl Into<String>,
        description: impl Into<String>,
    ) -> Self {
        self.description.insert(language.into(), description.into());
        self
    }

    /// Adds a `CIDR` entry (IPv4 or IPv6) to the database.
    ///
    /// # Errors
    ///
    /// Returns [`GeoError::InvalidCidr`] if `cidr` cannot be parsed or if an IPv6 `CIDR`
    /// is added to an `ip_version == 4` builder.
    pub fn add_cidr(&mut self, cidr: &str, entry: MmdbEntry) -> Result<(), GeoError> {
        let prefix = IpPrefix::parse(cidr)?;
        if self.ip_version == 4 && matches!(prefix, IpPrefix::V6 { .. }) {
            return Err(GeoError::InvalidCidr {
                cidr: cidr.to_owned(),
                reason: "cannot insert IPv6 CIDR into an IPv4-only MMDB".to_owned(),
            });
        }
        self.entries.push((prefix, entry));
        Ok(())
    }

    /// Adds an IPv4 `CIDR` entry directly.
    ///
    /// # Errors
    ///
    /// Returns [`GeoError::InvalidCidr`] if `prefix_len > 32`.
    pub fn add_v4(
        &mut self,
        addr: Ipv4Addr,
        prefix_len: u8,
        entry: MmdbEntry,
    ) -> Result<(), GeoError> {
        let prefix = IpPrefix::from_v4(addr, prefix_len)?;
        self.entries.push((prefix, entry));
        Ok(())
    }

    /// Adds an IPv6 `CIDR` entry directly.
    ///
    /// # Errors
    ///
    /// Returns [`GeoError::InvalidCidr`] if `prefix_len > 128` or `ip_version == 4`.
    pub fn add_v6(
        &mut self,
        addr: Ipv6Addr,
        prefix_len: u8,
        entry: MmdbEntry,
    ) -> Result<(), GeoError> {
        if self.ip_version == 4 {
            return Err(GeoError::InvalidCidr {
                cidr: format!("{addr}/{prefix_len}"),
                reason: "cannot insert IPv6 CIDR into an IPv4-only MMDB".to_owned(),
            });
        }
        let prefix = IpPrefix::from_v6(addr, prefix_len)?;
        self.entries.push((prefix, entry));
        Ok(())
    }

    /// Builds and serializes the complete deterministic `.mmdb` v2 byte stream.
    ///
    /// # Errors
    ///
    /// Returns [`GeoError`] if any entry fails validation or the resulting search tree
    /// and data offsets overflow the configured `record_size`.
    pub fn build(&self) -> Result<Vec<u8>, GeoError> {
        let mut data_encoder = DataSectionEncoder::new();
        let mut prepared: Vec<(u128, u8, usize, usize)> = Vec::with_capacity(self.entries.len());

        for (seq, (prefix, entry)) in self.entries.iter().enumerate() {
            let (bits, depth) = match *prefix {
                IpPrefix::V4 {
                    network,
                    prefix_len,
                } => {
                    if self.ip_version == 4 {
                        (u128::from(network) << 96, prefix_len)
                    } else {
                        // IPv4 networks live inside ::/96 in IPv6 trees.
                        (u128::from(network), 96 + prefix_len)
                    }
                }
                IpPrefix::V6 {
                    network,
                    prefix_len,
                } => {
                    if self.ip_version == 4 {
                        return Err(GeoError::InvalidCidr {
                            cidr: format!("{}/{prefix_len}", Ipv6Addr::from(network)),
                            reason: "cannot insert IPv6 CIDR into an IPv4-only MMDB".to_owned(),
                        });
                    }
                    (network, prefix_len)
                }
            };

            let data_offset = data_encoder.encode_entry(entry);
            prepared.push((bits, depth, seq, data_offset));
        }

        // Sort shortest prefix first (preserving insertion order for ties) so that
        // broader prefixes are always split cleanly by more specific prefixes.
        prepared.sort_by_key(|&(_, depth, seq, _)| (depth, seq));

        let mut nodes: Vec<[TreeSlot; 2]> = vec![[TreeSlot::Empty, TreeSlot::Empty]];
        for (bits, depth, _, data_offset) in prepared {
            insert_tree_entry(&mut nodes, bits, depth, data_offset);
        }

        let node_count = nodes.len();
        let max_record = match self.record_size {
            24 => (1usize << 24) - 1,
            28 => (1usize << 28) - 1,
            32 => usize::try_from(u32::MAX).unwrap_or(usize::MAX),
            other => return Err(GeoError::UnsupportedRecordSize(other)),
        };

        let mut out = Vec::with_capacity(
            node_count * usize::from(self.record_size / 4)
                + DATA_SEPARATOR_SIZE
                + data_encoder.buf.len()
                + METADATA_MAGIC.len()
                + 256,
        );

        for [left_slot, right_slot] in &nodes {
            let left = slot_to_record(*left_slot, node_count);
            let right = slot_to_record(*right_slot, node_count);
            if left > max_record || right > max_record {
                return Err(GeoError::RecordSizeOverflow {
                    record_size: self.record_size,
                    max_record,
                    needed: left.max(right),
                });
            }
            write_tree_node(&mut out, self.record_size, left, right)?;
        }

        out.extend_from_slice(&[0u8; DATA_SEPARATOR_SIZE]);
        out.extend_from_slice(&data_encoder.buf);
        out.extend_from_slice(METADATA_MAGIC);

        let meta_map = self.build_metadata_map(node_count)?;
        encode_mmdb_value(&mut out, &meta_map);

        Ok(out)
    }

    fn build_metadata_map(&self, node_count: usize) -> Result<MmdbValue, GeoError> {
        let mut meta = BTreeMap::new();
        meta.insert(
            "binary_format_major_version".to_owned(),
            MmdbValue::Uint16(2),
        );
        meta.insert(
            "binary_format_minor_version".to_owned(),
            MmdbValue::Uint16(0),
        );
        meta.insert(
            "build_epoch".to_owned(),
            MmdbValue::Uint64(self.build_epoch),
        );
        meta.insert(
            "database_type".to_owned(),
            MmdbValue::Utf8String(self.database_type.clone()),
        );
        let desc_map = self
            .description
            .iter()
            .map(|(k, v)| (k.clone(), MmdbValue::Utf8String(v.clone())))
            .collect();
        meta.insert("description".to_owned(), MmdbValue::Map(desc_map));
        meta.insert("ip_version".to_owned(), MmdbValue::Uint16(self.ip_version));
        let langs = self
            .languages
            .iter()
            .cloned()
            .map(MmdbValue::Utf8String)
            .collect();
        meta.insert("languages".to_owned(), MmdbValue::Array(langs));
        let node_count_u32 =
            u32::try_from(node_count).map_err(|_| GeoError::RecordSizeOverflow {
                record_size: self.record_size,
                max_record: usize::try_from(u32::MAX).unwrap_or(usize::MAX),
                needed: node_count,
            })?;
        meta.insert("node_count".to_owned(), MmdbValue::Uint32(node_count_u32));
        meta.insert(
            "record_size".to_owned(),
            MmdbValue::Uint16(self.record_size),
        );
        Ok(MmdbValue::Map(meta))
    }
}

#[derive(Debug, Clone, Copy)]
enum TreeSlot {
    Empty,
    Leaf(usize),
    Node(usize),
}

fn insert_tree_entry(nodes: &mut Vec<[TreeSlot; 2]>, bits: u128, depth: u8, data_offset: usize) {
    if depth == 0 {
        nodes[0] = [TreeSlot::Leaf(data_offset), TreeSlot::Leaf(data_offset)];
        return;
    }

    let mut curr = 0usize;
    for step in 0..depth {
        let bit_idx = usize::from(((bits >> (127 - u32::from(step))) & 1) != 0);
        if step + 1 == depth {
            nodes[curr][bit_idx] = TreeSlot::Leaf(data_offset);
        } else {
            match nodes[curr][bit_idx] {
                TreeSlot::Empty => {
                    let next = nodes.len();
                    nodes.push([TreeSlot::Empty, TreeSlot::Empty]);
                    nodes[curr][bit_idx] = TreeSlot::Node(next);
                    curr = next;
                }
                TreeSlot::Leaf(existing_off) => {
                    let next = nodes.len();
                    nodes.push([TreeSlot::Leaf(existing_off), TreeSlot::Leaf(existing_off)]);
                    nodes[curr][bit_idx] = TreeSlot::Node(next);
                    curr = next;
                }
                TreeSlot::Node(next) => {
                    curr = next;
                }
            }
        }
    }
}

const fn slot_to_record(slot: TreeSlot, node_count: usize) -> usize {
    match slot {
        TreeSlot::Empty => node_count,
        TreeSlot::Node(idx) => idx,
        TreeSlot::Leaf(data_offset) => node_count + DATA_SEPARATOR_SIZE + data_offset,
    }
}

const fn byte_at(val: usize, shift: u32) -> u8 {
    (val >> shift).to_le_bytes()[0]
}

fn write_tree_node(
    out: &mut Vec<u8>,
    record_size: u16,
    left: usize,
    right: usize,
) -> Result<(), GeoError> {
    match record_size {
        24 => {
            out.push(byte_at(left, 16));
            out.push(byte_at(left, 8));
            out.push(byte_at(left, 0));
            out.push(byte_at(right, 16));
            out.push(byte_at(right, 8));
            out.push(byte_at(right, 0));
        }
        28 => {
            let mid = ((byte_at(left, 24) & 0x0F) << 4) | (byte_at(right, 24) & 0x0F);
            out.push(byte_at(left, 16));
            out.push(byte_at(left, 8));
            out.push(byte_at(left, 0));
            out.push(mid);
            out.push(byte_at(right, 16));
            out.push(byte_at(right, 8));
            out.push(byte_at(right, 0));
        }
        32 => {
            let l32 = u32::try_from(left).map_err(|_| GeoError::RecordSizeOverflow {
                record_size,
                max_record: usize::try_from(u32::MAX).unwrap_or(usize::MAX),
                needed: left,
            })?;
            let r32 = u32::try_from(right).map_err(|_| GeoError::RecordSizeOverflow {
                record_size,
                max_record: usize::try_from(u32::MAX).unwrap_or(usize::MAX),
                needed: right,
            })?;
            out.extend_from_slice(&l32.to_be_bytes());
            out.extend_from_slice(&r32.to_be_bytes());
        }
        other => return Err(GeoError::UnsupportedRecordSize(other)),
    }
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct EntryKey {
    country: Option<String>,
    region: Option<String>,
    city: Option<String>,
    lat_bits: Option<u64>,
    lon_bits: Option<u64>,
    asn: Option<u32>,
    as_org: Option<String>,
}

impl From<&MmdbEntry> for EntryKey {
    fn from(entry: &MmdbEntry) -> Self {
        Self {
            country: entry.country.clone(),
            region: entry.region.clone(),
            city: entry.city.clone(),
            lat_bits: entry.latitude.map(f64::to_bits),
            lon_bits: entry.longitude.map(f64::to_bits),
            asn: entry.asn,
            as_org: entry.as_org.clone(),
        }
    }
}

struct DataSectionEncoder {
    buf: Vec<u8>,
    entry_offsets: BTreeMap<EntryKey, usize>,
    string_offsets: BTreeMap<String, usize>,
}

impl DataSectionEncoder {
    const fn new() -> Self {
        Self {
            buf: Vec::new(),
            entry_offsets: BTreeMap::new(),
            string_offsets: BTreeMap::new(),
        }
    }

    fn encode_entry(&mut self, entry: &MmdbEntry) -> usize {
        let key = EntryKey::from(entry);
        if let Some(&existing) = self.entry_offsets.get(&key) {
            return existing;
        }

        let offset = self.buf.len();
        let mut field_count = 0usize;
        if entry.asn.is_some() {
            field_count += 1;
        }
        if entry.as_org.is_some() {
            field_count += 1;
        }
        if entry.city.is_some() {
            field_count += 1;
        }
        if entry.country.is_some() {
            field_count += 1;
        }
        if entry.latitude.is_some() || entry.longitude.is_some() {
            field_count += 1;
        }
        if entry.region.is_some() {
            field_count += 1;
        }

        write_type_header(&mut self.buf, DataType::Map, field_count);

        if let Some(asn) = entry.asn {
            self.write_interned_str("autonomous_system_number");
            write_uint32(&mut self.buf, asn);
        }
        if let Some(as_org) = &entry.as_org {
            self.write_interned_str("autonomous_system_organization");
            self.write_interned_str(as_org);
        }
        if let Some(city) = &entry.city {
            self.write_interned_str("city");
            write_type_header(&mut self.buf, DataType::Map, 1);
            self.write_interned_str("names");
            write_type_header(&mut self.buf, DataType::Map, 1);
            self.write_interned_str("en");
            self.write_interned_str(city);
        }
        if let Some(country) = &entry.country {
            self.write_interned_str("country");
            write_type_header(&mut self.buf, DataType::Map, 1);
            self.write_interned_str("iso_code");
            self.write_interned_str(country);
        }
        if entry.latitude.is_some() || entry.longitude.is_some() {
            self.write_interned_str("location");
            let loc_fields =
                usize::from(entry.latitude.is_some()) + usize::from(entry.longitude.is_some());
            write_type_header(&mut self.buf, DataType::Map, loc_fields);
            if let Some(lat) = entry.latitude {
                self.write_interned_str("latitude");
                write_double(&mut self.buf, lat);
            }
            if let Some(lon) = entry.longitude {
                self.write_interned_str("longitude");
                write_double(&mut self.buf, lon);
            }
        }
        if let Some(region) = &entry.region {
            self.write_interned_str("subdivisions");
            write_type_header(&mut self.buf, DataType::Array, 1);
            write_type_header(&mut self.buf, DataType::Map, 1);
            self.write_interned_str("iso_code");
            self.write_interned_str(region);
        }

        self.entry_offsets.insert(key, offset);
        offset
    }

    fn write_interned_str(&mut self, s: &str) {
        if let Some(&target_offset) = self.string_offsets.get(s) {
            write_pointer(&mut self.buf, target_offset);
        } else {
            let offset = self.buf.len();
            write_utf8_string(&mut self.buf, s);
            self.string_offsets.insert(s.to_owned(), offset);
        }
    }
}

pub(crate) fn write_pointer(buf: &mut Vec<u8>, offset: usize) {
    if offset < 2048 {
        buf.push(0x20 | (byte_at(offset, 8) & 0x07));
        buf.push(byte_at(offset, 0));
    } else if offset < 526_336 {
        let v = offset - 2048;
        buf.push(0x28 | (byte_at(v, 16) & 0x07));
        buf.push(byte_at(v, 8));
        buf.push(byte_at(v, 0));
    } else if offset < 134_744_064 {
        let v = offset - 526_336;
        buf.push(0x30 | (byte_at(v, 24) & 0x07));
        buf.push(byte_at(v, 16));
        buf.push(byte_at(v, 8));
        buf.push(byte_at(v, 0));
    } else {
        buf.push(0x38);
        buf.push(byte_at(offset, 24));
        buf.push(byte_at(offset, 16));
        buf.push(byte_at(offset, 8));
        buf.push(byte_at(offset, 0));
    }
}

pub(crate) fn write_type_header(buf: &mut Vec<u8>, data_type: DataType, size: usize) {
    let raw_type = data_type as u8;
    let size_bits = match size {
        0..=28 => byte_at(size, 0),
        29..=284 => 29,
        285..=65_820 => 30,
        _ => 31,
    };

    if raw_type >= 8 {
        buf.push(size_bits);
        buf.push(raw_type - 7);
    } else {
        buf.push((raw_type << 5) | size_bits);
    }

    match size_bits {
        29 => {
            buf.push(byte_at(size - 29, 0));
        }
        30 => {
            let rem = size - 285;
            buf.push(byte_at(rem, 8));
            buf.push(byte_at(rem, 0));
        }
        31 => {
            let rem = size - 65_821;
            buf.push(byte_at(rem, 16));
            buf.push(byte_at(rem, 8));
            buf.push(byte_at(rem, 0));
        }
        _ => {}
    }
}

fn write_utf8_string(buf: &mut Vec<u8>, s: &str) {
    write_type_header(buf, DataType::Utf8String, s.len());
    buf.extend_from_slice(s.as_bytes());
}

fn write_double(buf: &mut Vec<u8>, v: f64) {
    write_type_header(buf, DataType::Double, 8);
    buf.extend_from_slice(&v.to_be_bytes());
}

fn write_uint_bytes(buf: &mut Vec<u8>, data_type: DataType, be_bytes: &[u8]) {
    let first_nonzero = be_bytes
        .iter()
        .position(|&b| b != 0)
        .unwrap_or(be_bytes.len());
    let minimal = &be_bytes[first_nonzero..];
    write_type_header(buf, data_type, minimal.len());
    buf.extend_from_slice(minimal);
}

fn write_uint32(buf: &mut Vec<u8>, v: u32) {
    write_uint_bytes(buf, DataType::Uint32, &v.to_be_bytes());
}

/// Encodes an arbitrary [`MmdbValue`] in MaxMind DB v2 wire format.
pub(crate) fn encode_mmdb_value(buf: &mut Vec<u8>, value: &MmdbValue) {
    match value {
        MmdbValue::Utf8String(s) => write_utf8_string(buf, s),
        MmdbValue::Double(v) => write_double(buf, *v),
        MmdbValue::Float(v) => {
            write_type_header(buf, DataType::Float, 4);
            buf.extend_from_slice(&v.to_be_bytes());
        }
        MmdbValue::Bytes(b) => {
            write_type_header(buf, DataType::Bytes, b.len());
            buf.extend_from_slice(b);
        }
        MmdbValue::Uint16(v) => write_uint_bytes(buf, DataType::Uint16, &v.to_be_bytes()),
        MmdbValue::Uint32(v) => write_uint_bytes(buf, DataType::Uint32, &v.to_be_bytes()),
        MmdbValue::Int32(v) => {
            let bytes = v.to_be_bytes();
            if *v < 0 {
                write_type_header(buf, DataType::Int32, 4);
                buf.extend_from_slice(&bytes);
            } else {
                write_uint_bytes(buf, DataType::Int32, &bytes);
            }
        }
        MmdbValue::Uint64(v) => write_uint_bytes(buf, DataType::Uint64, &v.to_be_bytes()),
        MmdbValue::Uint128(v) => write_uint_bytes(buf, DataType::Uint128, &v.to_be_bytes()),
        MmdbValue::Boolean(b) => {
            write_type_header(buf, DataType::Boolean, usize::from(*b));
        }
        MmdbValue::Array(items) => {
            write_type_header(buf, DataType::Array, items.len());
            for item in items {
                encode_mmdb_value(buf, item);
            }
        }
        MmdbValue::Map(map) => {
            write_type_header(buf, DataType::Map, map.len());
            for (k, v) in map {
                write_utf8_string(buf, k);
                encode_mmdb_value(buf, v);
            }
        }
    }
}
