//! Lock-free `ArcSwap`-backed [`GeoEngine`] and spherical `Haversine` distance calculation.

use std::net::IpAddr;
use std::path::Path;
use std::sync::Arc;

use arc_swap::{ArcSwap, Guard};
use parking_lot::Mutex;

use crate::error::GeoError;
use crate::mmdb::{GeoLocation, GeoLocationRef, MmdbReader};
use crate::radix::{GeoOverrideEntry, OverrideRadixTrie};

/// Mean volumetric Earth radius in kilometers (`IUGG` standard).
const EARTH_RADIUS_KM: f64 = 6371.0;

/// Zero-allocation borrowed geo-location and `ASN` view produced by [`GeoState::lookup_ref`].
#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct GeoLookupRef<'a> {
    /// ISO 3166-1 alpha-2 country code.
    pub country: Option<&'a str>,
    /// Subdivision / province / state code.
    pub region: Option<&'a str>,
    /// English city name.
    pub city: Option<&'a str>,
    /// WGS84 latitude in degrees.
    pub latitude: Option<f64>,
    /// WGS84 longitude in degrees.
    pub longitude: Option<f64>,
    /// Autonomous System Number.
    pub asn: Option<u32>,
    /// Autonomous System organization name.
    pub as_org: Option<&'a str>,
    /// Matched ISP / routing view tag (from `CIDR` or `ASN` override).
    pub isp_tag: Option<&'a str>,
    /// Identifier of the matching override rule, if any.
    pub matched_override_id: Option<&'a str>,
}

impl<'a> GeoLookupRef<'a> {
    /// Returns `true` if no geo, coordinate, `ASN`, or `ISP` tag fields are populated.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.country.is_none()
            && self.region.is_none()
            && self.city.is_none()
            && self.latitude.is_none()
            && self.longitude.is_none()
            && self.asn.is_none()
            && self.as_org.is_none()
            && self.isp_tag.is_none()
    }

    fn apply_override(&mut self, entry: &'a GeoOverrideEntry) {
        if let Some(country) = entry.country.as_deref() {
            self.country = Some(country);
        }
        if let Some(region) = entry.region.as_deref() {
            self.region = Some(region);
        }
        if let Some(city) = entry.city.as_deref() {
            self.city = Some(city);
        }
        if let Some(asn) = entry.asn {
            self.asn = Some(asn);
        }
        if let Some(as_org) = entry.as_org.as_deref() {
            self.as_org = Some(as_org);
        }
        if let Some(isp_tag) = entry.isp_tag.as_deref() {
            self.isp_tag = Some(isp_tag);
        }
        if let Some(lat) = entry.latitude {
            self.latitude = Some(lat);
        }
        if let Some(lon) = entry.longitude {
            self.longitude = Some(lon);
        }
        self.matched_override_id = Some(entry.id.as_str());
    }

    /// Converts this zero-copy view into an owned [`GeoLookupResult`].
    #[must_use]
    pub fn to_owned_result(self) -> GeoLookupResult {
        GeoLookupResult {
            country: self.country.map(ToOwned::to_owned),
            region: self.region.map(ToOwned::to_owned),
            city: self.city.map(ToOwned::to_owned),
            latitude: self.latitude,
            longitude: self.longitude,
            asn: self.asn,
            as_org: self.as_org.map(ToOwned::to_owned),
            isp_tag: self.isp_tag.map(ToOwned::to_owned),
            matched_override_id: self.matched_override_id.map(ToOwned::to_owned),
        }
    }
}

impl<'a> From<GeoLocationRef<'a>> for GeoLookupRef<'a> {
    fn from(loc: GeoLocationRef<'a>) -> Self {
        Self {
            country: loc.country,
            region: loc.region,
            city: loc.city,
            latitude: loc.latitude,
            longitude: loc.longitude,
            asn: loc.asn,
            as_org: loc.as_org,
            isp_tag: None,
            matched_override_id: None,
        }
    }
}

/// Combined geo-location and `ASN` result produced by [`GeoEngine::lookup`].
#[derive(Debug, Clone, Default, PartialEq)]
pub struct GeoLookupResult {
    /// ISO 3166-1 alpha-2 country code.
    pub country: Option<String>,
    /// Subdivision / province / state code.
    pub region: Option<String>,
    /// English city name.
    pub city: Option<String>,
    /// WGS84 latitude in degrees.
    pub latitude: Option<f64>,
    /// WGS84 longitude in degrees.
    pub longitude: Option<f64>,
    /// Autonomous System Number.
    pub asn: Option<u32>,
    /// Autonomous System organization name.
    pub as_org: Option<String>,
    /// Matched ISP / routing view tag (from `CIDR` or `ASN` override).
    pub isp_tag: Option<String>,
    /// Identifier of the matching override rule, if any.
    pub matched_override_id: Option<String>,
}

impl GeoLookupResult {
    /// Returns `true` if no geo, coordinate, `ASN`, or `ISP` tag fields are populated.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.country.is_none()
            && self.region.is_none()
            && self.city.is_none()
            && self.latitude.is_none()
            && self.longitude.is_none()
            && self.asn.is_none()
            && self.as_org.is_none()
            && self.isp_tag.is_none()
    }

    /// Borrows this owned result as a [`GeoLookupRef`].
    #[must_use]
    pub fn as_ref(&self) -> GeoLookupRef<'_> {
        GeoLookupRef {
            country: self.country.as_deref(),
            region: self.region.as_deref(),
            city: self.city.as_deref(),
            latitude: self.latitude,
            longitude: self.longitude,
            asn: self.asn,
            as_org: self.as_org.as_deref(),
            isp_tag: self.isp_tag.as_deref(),
            matched_override_id: self.matched_override_id.as_deref(),
        }
    }
}

impl From<GeoLocation> for GeoLookupResult {
    fn from(loc: GeoLocation) -> Self {
        Self {
            country: loc.country,
            region: loc.region,
            city: loc.city,
            latitude: loc.latitude,
            longitude: loc.longitude,
            asn: loc.asn,
            as_org: loc.as_org,
            isp_tag: None,
            matched_override_id: None,
        }
    }
}

/// Immutable snapshot held atomically inside [`GeoEngine`].
#[derive(Debug, Clone, Default)]
pub struct GeoState {
    /// Optional loaded `MMDB` database reader.
    pub mmdb: Option<MmdbReader>,
    /// `CIDR` / `ASN` override radix trie evaluated with higher precedence than `mmdb`.
    pub overrides: OverrideRadixTrie,
}

impl GeoState {
    /// Performs a zero-allocation geo/ASN lookup borrowing directly from `self`.
    #[must_use]
    pub fn lookup_ref(&self, ip: IpAddr) -> GeoLookupRef<'_> {
        let mut result = self
            .mmdb
            .as_ref()
            .and_then(|reader| reader.lookup_ref(ip).ok().flatten())
            .map(GeoLookupRef::from)
            .unwrap_or_default();

        let cidr_override = self.overrides.lookup(ip);
        let effective_asn = cidr_override.and_then(|o| o.asn).or(result.asn);

        if let Some(asn) = effective_asn
            && let Some(asn_override) = self.overrides.lookup_asn(asn)
        {
            result.apply_override(asn_override);
        }

        if let Some(entry) = cidr_override {
            result.apply_override(entry);
        }

        result
    }
}

/// Lock-free geo-location and `ASN` lookup engine backed by `ArcSwap<GeoState>`.
///
/// Hot-path [`GeoEngine::load_state`] + [`GeoState::lookup_ref`] performs a wait-free atomic
/// pointer load with zero locks and zero heap allocations, while cold-path
/// [`GeoEngine::reload_mmdb`] and [`GeoEngine::reload_overrides`] serialize writers to prevent
/// lost updates across concurrent reloads.
#[derive(Debug)]
pub struct GeoEngine {
    state: ArcSwap<GeoState>,
    reload_lock: Mutex<()>,
}

impl Default for GeoEngine {
    fn default() -> Self {
        Self::new()
    }
}

impl GeoEngine {
    /// Creates an empty [`GeoEngine`] with no `MMDB` and no override rules.
    #[must_use]
    pub fn new() -> Self {
        Self::with_state(None, OverrideRadixTrie::new())
    }

    /// Creates a [`GeoEngine`] initialized with an optional [`MmdbReader`] and [`OverrideRadixTrie`].
    #[must_use]
    pub fn with_state(mmdb: Option<MmdbReader>, overrides: OverrideRadixTrie) -> Self {
        Self {
            state: ArcSwap::from_pointee(GeoState { mmdb, overrides }),
            reload_lock: Mutex::new(()),
        }
    }

    /// Creates a [`GeoEngine`] from raw `.mmdb` v2 bytes.
    ///
    /// # Errors
    ///
    /// Returns [`GeoError`] if the `.mmdb` payload is invalid.
    pub fn from_mmdb_bytes(bytes: Arc<[u8]>) -> Result<Self, GeoError> {
        let reader = MmdbReader::from_bytes(bytes)?;
        Ok(Self::with_state(Some(reader), OverrideRadixTrie::new()))
    }

    /// Creates a [`GeoEngine`] by opening an `.mmdb` v2 file on disk.
    ///
    /// # Errors
    ///
    /// Returns [`GeoError`] if reading or parsing the file fails.
    pub fn open_mmdb(path: impl AsRef<Path>) -> Result<Self, GeoError> {
        let reader = MmdbReader::open(path)?;
        Ok(Self::with_state(Some(reader), OverrideRadixTrie::new()))
    }

    /// Loads a lock-free guard to the active [`GeoState`] for zero-allocation [`GeoState::lookup_ref`].
    #[must_use]
    pub fn load_state(&self) -> Guard<Arc<GeoState>> {
        self.state.load()
    }

    /// Performs a lock-free geo/ASN lookup for `ip`.
    ///
    /// Resolution order (lowest to highest priority):
    /// 1. `MMDB` database record (if loaded)
    /// 2. `ASN` override entry (if an `ASN` was resolved)
    /// 3. `CIDR` longest-prefix match override entry (partial `Some` fields overlay the base)
    #[must_use]
    pub fn lookup(&self, ip: IpAddr) -> GeoLookupResult {
        self.state.load().lookup_ref(ip).to_owned_result()
    }

    /// Atomically replaces the active [`MmdbReader`] while preserving current overrides.
    pub fn reload_mmdb(&self, mmdb: Option<MmdbReader>) {
        let _guard = self.reload_lock.lock();
        let cur = self.state.load();
        let next = GeoState {
            mmdb,
            overrides: cur.overrides.clone(),
        };
        self.state.store(Arc::new(next));
    }

    /// Parses and atomically swaps in a new [`MmdbReader`] from raw `.mmdb` bytes.
    ///
    /// # Errors
    ///
    /// Returns [`GeoError`] without modifying the active state if parsing fails.
    pub fn reload_mmdb_bytes(&self, bytes: Arc<[u8]>) -> Result<(), GeoError> {
        let reader = MmdbReader::from_bytes(bytes)?;
        self.reload_mmdb(Some(reader));
        Ok(())
    }

    /// Opens and atomically swaps in a new [`MmdbReader`] from disk.
    ///
    /// # Errors
    ///
    /// Returns [`GeoError`] without modifying the active state if reading or parsing fails.
    pub fn reload_mmdb_file(&self, path: impl AsRef<Path>) -> Result<(), GeoError> {
        let reader = MmdbReader::open(path)?;
        self.reload_mmdb(Some(reader));
        Ok(())
    }

    /// Atomically replaces the active [`OverrideRadixTrie`] while preserving the current `MMDB`.
    pub fn reload_overrides(&self, overrides: OverrideRadixTrie) {
        let _guard = self.reload_lock.lock();
        let cur = self.state.load();
        let next = GeoState {
            mmdb: cur.mmdb.clone(),
            overrides,
        };
        self.state.store(Arc::new(next));
    }

    /// Builds an [`OverrideRadixTrie`] from `entries` and atomically swaps it in.
    ///
    /// # Errors
    ///
    /// Returns [`GeoError::InvalidCidr`] without modifying active state if any entry is invalid.
    pub fn reload_override_entries(&self, entries: &[GeoOverrideEntry]) -> Result<(), GeoError> {
        let trie = OverrideRadixTrie::from_entries(entries)?;
        self.reload_overrides(trie);
        Ok(())
    }

    /// Returns `true` if an `MMDB` reader is currently loaded.
    #[must_use]
    pub fn has_mmdb(&self) -> bool {
        self.state.load().mmdb.is_some()
    }

    /// Returns the number of `CIDR` override rules currently active.
    #[must_use]
    pub fn override_count(&self) -> usize {
        self.state.load().overrides.len()
    }
}

/// Computes the great-circle spherical distance in kilometers between two WGS84 coordinates
/// using the `Haversine` formula (`R = 6371.0 km`).
#[must_use]
pub fn haversine_km(lat1_deg: f64, lon1_deg: f64, lat2_deg: f64, lon2_deg: f64) -> f64 {
    let d_lat = (lat2_deg - lat1_deg).to_radians();
    let d_lon = (lon2_deg - lon1_deg).to_radians();
    let lat1 = lat1_deg.to_radians();
    let lat2 = lat2_deg.to_radians();

    let sin_dlat = (d_lat * 0.5).sin();
    let sin_dlon = (d_lon * 0.5).sin();

    let a = (sin_dlat * sin_dlat + lat1.cos() * lat2.cos() * sin_dlon * sin_dlon).clamp(0.0, 1.0);
    let c = 2.0 * a.sqrt().asin();
    EARTH_RADIUS_KM * c
}
