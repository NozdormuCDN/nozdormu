//! Shared `MMDB` v2 constants, metadata, data value, and location types.

use std::collections::BTreeMap;

/// 14-byte magic marker preceding the `MMDB` metadata map.
pub(crate) const METADATA_MAGIC: &[u8; 14] = b"\xab\xcd\xefMaxMind.com";

/// Size in bytes of the zeroed separator between the search tree and the data section.
pub(crate) const DATA_SEPARATOR_SIZE: usize = 16;

/// Maximum trailing bytes scanned backwards from EOF to locate [`METADATA_MAGIC`] (128 KiB).
pub(crate) const MAX_METADATA_SCAN_BYTES: usize = 128 * 1024;

/// Maximum number of pointer dereference hops allowed while decoding an `MMDB` value.
pub(crate) const MAX_POINTER_DEPTH: usize = 16;

/// Maximum recursive nesting depth (maps, arrays, pointers) allowed while decoding an `MMDB` value.
pub(crate) const MAX_CONTAINER_DEPTH: usize = 64;

/// `MMDB` data section type tags per the MaxMind DB v2 specification.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub(crate) enum DataType {
    /// Extended type (`0` in the 3-bit header; actual type = `7 + next_byte`).
    Extended = 0,
    /// Pointer to another offset in the data (or metadata) section.
    Pointer = 1,
    /// UTF-8 encoded string.
    Utf8String = 2,
    /// IEEE-754 64-bit big-endian floating-point number.
    Double = 3,
    /// Arbitrary byte slice.
    Bytes = 4,
    /// Unsigned 16-bit big-endian integer (0..=2 bytes).
    Uint16 = 5,
    /// Unsigned 32-bit big-endian integer (0..=4 bytes).
    Uint32 = 6,
    /// Ordered key-value map (`String -> Value`).
    Map = 7,
    /// Signed 32-bit big-endian integer (0..=4 bytes).
    Int32 = 8,
    /// Unsigned 64-bit big-endian integer (0..=8 bytes).
    Uint64 = 9,
    /// Unsigned 128-bit big-endian integer (0..=16 bytes).
    Uint128 = 10,
    /// Ordered sequence of values.
    Array = 11,
    /// Deprecated data cache container (rejected during decoding).
    DataCacheContainer = 12,
    /// End marker (rejected outside internal streaming formats).
    EndMarker = 13,
    /// Boolean flag (`0` bytes = `false`, `1` byte = `true`).
    Boolean = 14,
    /// IEEE-754 32-bit big-endian floating-point number.
    Float = 15,
}

impl DataType {
    pub(crate) const fn from_raw(raw: u8) -> Option<Self> {
        match raw {
            0 => Some(Self::Extended),
            1 => Some(Self::Pointer),
            2 => Some(Self::Utf8String),
            3 => Some(Self::Double),
            4 => Some(Self::Bytes),
            5 => Some(Self::Uint16),
            6 => Some(Self::Uint32),
            7 => Some(Self::Map),
            8 => Some(Self::Int32),
            9 => Some(Self::Uint64),
            10 => Some(Self::Uint128),
            11 => Some(Self::Array),
            12 => Some(Self::DataCacheContainer),
            13 => Some(Self::EndMarker),
            14 => Some(Self::Boolean),
            15 => Some(Self::Float),
            _ => None,
        }
    }
}

/// Decoded `MMDB` v2 metadata header.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MmdbMetadata {
    /// Total number of nodes in the binary search tree.
    pub node_count: usize,
    /// Bit width of each left/right record in a search tree node (`24`, `28`, or `32`).
    pub record_size: u16,
    /// Address family stored in the search tree (`4` or `6`).
    pub ip_version: u16,
    /// Database type string (e.g. `"GeoLite2-City"`, `"GeoLite2-ASN"`).
    pub database_type: String,
    /// Build timestamp in Unix seconds.
    pub build_epoch: u64,
    /// Binary format major version (expected `2`).
    pub binary_format_major_version: u16,
    /// Binary format minor version (expected `0`).
    pub binary_format_minor_version: u16,
    /// Supported locale codes declared in metadata.
    pub languages: Vec<String>,
    /// Per-locale database descriptions.
    pub description: BTreeMap<String, String>,
}

/// Dynamically typed value decoded from an `MMDB` v2 data or metadata section.
#[derive(Debug, Clone, PartialEq)]
pub enum MmdbValue {
    /// UTF-8 string (`type = 2`).
    Utf8String(String),
    /// IEEE-754 double-precision float (`type = 3`).
    Double(f64),
    /// Opaque byte buffer (`type = 4`).
    Bytes(Vec<u8>),
    /// Unsigned 16-bit integer (`type = 5`).
    Uint16(u16),
    /// Unsigned 32-bit integer (`type = 6`).
    Uint32(u32),
    /// Key-value map (`type = 7`).
    Map(BTreeMap<String, Self>),
    /// Signed 32-bit integer (`type = 8`).
    Int32(i32),
    /// Unsigned 64-bit integer (`type = 9`).
    Uint64(u64),
    /// Unsigned 128-bit integer (`type = 10`).
    Uint128(u128),
    /// Value array (`type = 11`).
    Array(Vec<Self>),
    /// Boolean (`type = 14`).
    Boolean(bool),
    /// IEEE-754 single-precision float (`type = 15`).
    Float(f32),
}

impl MmdbValue {
    /// Attempts to interpret this value as an unsigned integer fitting in `u64`.
    #[must_use]
    pub fn as_u64(&self) -> Option<u64> {
        match *self {
            Self::Uint16(v) => Some(u64::from(v)),
            Self::Uint32(v) => Some(u64::from(v)),
            Self::Uint64(v) => Some(v),
            Self::Uint128(v) => u64::try_from(v).ok(),
            Self::Int32(v) => u64::try_from(v).ok(),
            _ => None,
        }
    }

    /// Attempts to interpret this value as an unsigned integer fitting in `u32`.
    #[must_use]
    pub fn as_u32(&self) -> Option<u32> {
        self.as_u64().and_then(|v| u32::try_from(v).ok())
    }

    /// Attempts to interpret this value as an unsigned integer fitting in `u16`.
    #[must_use]
    pub fn as_u16(&self) -> Option<u16> {
        self.as_u64().and_then(|v| u16::try_from(v).ok())
    }

    /// Returns the string slice if this value is [`MmdbValue::Utf8String`].
    #[must_use]
    pub fn as_str(&self) -> Option<&str> {
        match self {
            Self::Utf8String(s) => Some(s.as_str()),
            _ => None,
        }
    }
}

/// Zero-allocation borrowed geo-location and `ASN` attributes decoded directly from an `MMDB` buffer.
#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct GeoLocationRef<'a> {
    /// ISO 3166-1 alpha-2 country code (`country.iso_code`).
    pub country: Option<&'a str>,
    /// First subdivision ISO code (`subdivisions[0].iso_code`).
    pub region: Option<&'a str>,
    /// English city name (`city.names.en`).
    pub city: Option<&'a str>,
    /// Latitude in WGS84 degrees (`location.latitude`).
    pub latitude: Option<f64>,
    /// Longitude in WGS84 degrees (`location.longitude`).
    pub longitude: Option<f64>,
    /// Autonomous System Number (`autonomous_system_number`).
    pub asn: Option<u32>,
    /// Autonomous System organization (`autonomous_system_organization`).
    pub as_org: Option<&'a str>,
}

impl GeoLocationRef<'_> {
    /// Converts this borrowed view into an owned [`GeoLocation`].
    #[must_use]
    pub fn to_owned_location(self) -> GeoLocation {
        GeoLocation {
            country: self.country.map(ToOwned::to_owned),
            region: self.region.map(ToOwned::to_owned),
            city: self.city.map(ToOwned::to_owned),
            latitude: self.latitude,
            longitude: self.longitude,
            asn: self.asn,
            as_org: self.as_org.map(ToOwned::to_owned),
        }
    }
}

/// Structured geo-location and `ASN` attributes extracted from an `MMDB` lookup.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct GeoLocation {
    /// ISO 3166-1 alpha-2 country code (`country.iso_code`).
    pub country: Option<String>,
    /// First subdivision ISO code (`subdivisions[0].iso_code`).
    pub region: Option<String>,
    /// English city name (`city.names.en`).
    pub city: Option<String>,
    /// Latitude in WGS84 degrees (`location.latitude`).
    pub latitude: Option<f64>,
    /// Longitude in WGS84 degrees (`location.longitude`).
    pub longitude: Option<f64>,
    /// Autonomous System Number (`autonomous_system_number`).
    pub asn: Option<u32>,
    /// Autonomous System organization (`autonomous_system_organization`).
    pub as_org: Option<String>,
}

/// Entry specification written into an `MMDB` database by [`crate::MmdbBuilder`].
#[derive(Debug, Clone, Default, PartialEq)]
pub struct MmdbEntry {
    /// ISO 3166-1 alpha-2 country code (`country.iso_code`).
    pub country: Option<String>,
    /// First subdivision ISO code (`subdivisions[0].iso_code`).
    pub region: Option<String>,
    /// English city name (`city.names.en`).
    pub city: Option<String>,
    /// Latitude in WGS84 degrees (`location.latitude`).
    pub latitude: Option<f64>,
    /// Longitude in WGS84 degrees (`location.longitude`).
    pub longitude: Option<f64>,
    /// Autonomous System Number (`autonomous_system_number`).
    pub asn: Option<u32>,
    /// Autonomous System organization (`autonomous_system_organization`).
    pub as_org: Option<String>,
}

impl MmdbEntry {
    /// Creates an empty [`MmdbEntry`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Sets the ISO country code (`country.iso_code`).
    #[must_use]
    pub fn with_country(mut self, country: impl Into<String>) -> Self {
        self.country = Some(country.into());
        self
    }

    /// Sets the primary subdivision/region code (`subdivisions[0].iso_code`).
    #[must_use]
    pub fn with_region(mut self, region: impl Into<String>) -> Self {
        self.region = Some(region.into());
        self
    }

    /// Sets the English city name (`city.names.en`).
    #[must_use]
    pub fn with_city(mut self, city: impl Into<String>) -> Self {
        self.city = Some(city.into());
        self
    }

    /// Sets WGS84 latitude and longitude (`location.latitude` and `location.longitude`).
    #[must_use]
    pub fn with_coords(mut self, latitude: f64, longitude: f64) -> Self {
        self.latitude = Some(latitude);
        self.longitude = Some(longitude);
        self
    }

    /// Sets the Autonomous System Number (`autonomous_system_number`).
    #[must_use]
    pub fn with_asn(mut self, asn: u32) -> Self {
        self.asn = Some(asn);
        self
    }

    /// Sets the Autonomous System organization (`autonomous_system_organization`).
    #[must_use]
    pub fn with_as_org(mut self, as_org: impl Into<String>) -> Self {
        self.as_org = Some(as_org.into());
        self
    }
}

impl From<MmdbEntry> for GeoLocation {
    fn from(entry: MmdbEntry) -> Self {
        Self {
            country: entry.country,
            region: entry.region,
            city: entry.city,
            latitude: entry.latitude,
            longitude: entry.longitude,
            asn: entry.asn,
            as_org: entry.as_org,
        }
    }
}
