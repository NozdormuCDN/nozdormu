//! Dual-stack `CIDR` and `ASN` override radix trie with longest-prefix matching (`LPM`).

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::cidr::IpPrefix;
use crate::error::GeoError;

/// Custom geo-routing override rule associated with a `CIDR` prefix or `ASN`.
///
/// Any populated (`Some`) field overrides the corresponding field from an underlying
/// `MMDB` lookup, while `None` fields fall back to the `MMDB` result.
#[derive(Debug, Clone, PartialEq)]
pub struct GeoOverrideEntry {
    /// Unique rule identifier.
    pub id: String,
    /// IPv4 or IPv6 `CIDR` prefix (e.g. `"203.0.113.0/24"` or `"2001:db8::/32"`).
    pub cidr: String,
    /// Overridden ISO 3166-1 alpha-2 country code.
    pub country: Option<String>,
    /// Overridden subdivision/region code.
    pub region: Option<String>,
    /// Overridden English city name.
    pub city: Option<String>,
    /// Overridden Autonomous System Number.
    pub asn: Option<u32>,
    /// Overridden Autonomous System organization name.
    pub as_org: Option<String>,
    /// Overridden ISP / routing view tag (e.g. `"ct"`, `"cu"`, `"cmcc"`).
    pub isp_tag: Option<String>,
    /// Overridden WGS84 latitude in degrees.
    pub latitude: Option<f64>,
    /// Overridden WGS84 longitude in degrees.
    pub longitude: Option<f64>,
}

impl GeoOverrideEntry {
    /// Creates a new [`GeoOverrideEntry`] with all optional override fields unset.
    #[must_use]
    pub fn new(id: impl Into<String>, cidr: impl Into<String>) -> Self {
        Self {
            id: id.into(),
            cidr: cidr.into(),
            country: None,
            region: None,
            city: None,
            asn: None,
            as_org: None,
            isp_tag: None,
            latitude: None,
            longitude: None,
        }
    }

    /// Sets the overridden ISO country code.
    #[must_use]
    pub fn with_country(mut self, country: impl Into<String>) -> Self {
        self.country = Some(country.into());
        self
    }

    /// Sets the overridden region/province code.
    #[must_use]
    pub fn with_region(mut self, region: impl Into<String>) -> Self {
        self.region = Some(region.into());
        self
    }

    /// Sets the overridden city name.
    #[must_use]
    pub fn with_city(mut self, city: impl Into<String>) -> Self {
        self.city = Some(city.into());
        self
    }

    /// Sets the overridden `ASN`.
    #[must_use]
    pub const fn with_asn(mut self, asn: u32) -> Self {
        self.asn = Some(asn);
        self
    }

    /// Sets the overridden `AS` organization name.
    #[must_use]
    pub fn with_as_org(mut self, as_org: impl Into<String>) -> Self {
        self.as_org = Some(as_org.into());
        self
    }

    /// Sets the overridden ISP / view tag.
    #[must_use]
    pub fn with_isp_tag(mut self, isp_tag: impl Into<String>) -> Self {
        self.isp_tag = Some(isp_tag.into());
        self
    }

    /// Sets the overridden WGS84 coordinates in degrees.
    #[must_use]
    pub const fn with_coords(mut self, latitude: f64, longitude: f64) -> Self {
        self.latitude = Some(latitude);
        self.longitude = Some(longitude);
        self
    }

    /// Sets the overridden WGS84 coordinates from fixed-point `1e-7` degree integers.
    #[must_use]
    pub fn with_coords_e7(mut self, lat_e7: Option<i32>, lon_e7: Option<i32>) -> Self {
        self.latitude = lat_e7.map(|v| f64::from(v) / 10_000_000.0);
        self.longitude = lon_e7.map(|v| f64::from(v) / 10_000_000.0);
        self
    }
}

#[derive(Debug, Clone, Copy, Default)]
struct RadixNode {
    children: [Option<usize>; 2],
    entry_idx: Option<usize>,
}

/// Dual-stack binary radix trie for IPv4/IPv6 `CIDR` longest-prefix matching (`LPM`)
/// and optional `ASN`-level tag overrides.
#[derive(Debug, Clone)]
pub struct OverrideRadixTrie {
    v4_nodes: Vec<RadixNode>,
    v6_nodes: Vec<RadixNode>,
    entries: Vec<GeoOverrideEntry>,
    asn_overrides: BTreeMap<u32, GeoOverrideEntry>,
    cidr_count: usize,
}

impl Default for OverrideRadixTrie {
    fn default() -> Self {
        Self::new()
    }
}

impl OverrideRadixTrie {
    /// Creates an empty [`OverrideRadixTrie`].
    #[must_use]
    pub fn new() -> Self {
        Self {
            v4_nodes: vec![RadixNode::default()],
            v6_nodes: vec![RadixNode::default()],
            entries: Vec::new(),
            asn_overrides: BTreeMap::new(),
            cidr_count: 0,
        }
    }

    /// Builds an [`OverrideRadixTrie`] from a slice of [`GeoOverrideEntry`] items.
    ///
    /// # Errors
    ///
    /// Returns [`GeoError::InvalidCidr`] if any entry has a malformed `cidr`.
    pub fn from_entries(entries: &[GeoOverrideEntry]) -> Result<Self, GeoError> {
        let mut trie = Self::new();
        for entry in entries {
            trie.insert(entry.clone())?;
        }
        Ok(trie)
    }

    /// Inserts or replaces a `CIDR` override rule in the radix trie.
    ///
    /// # Errors
    ///
    /// Returns [`GeoError::InvalidCidr`] if `entry.cidr` cannot be parsed.
    pub fn insert(&mut self, entry: GeoOverrideEntry) -> Result<(), GeoError> {
        let prefix = IpPrefix::parse(&entry.cidr)?;
        let entry_idx = self.entries.len();
        self.entries.push(entry);

        match prefix {
            IpPrefix::V4 {
                network,
                prefix_len,
            } => {
                let is_new = insert_bits(
                    &mut self.v4_nodes,
                    u128::from(network) << 96,
                    prefix_len,
                    entry_idx,
                );
                if is_new {
                    self.cidr_count += 1;
                }
            }
            IpPrefix::V6 {
                network,
                prefix_len,
            } => {
                let is_new = insert_bits(&mut self.v6_nodes, network, prefix_len, entry_idx);
                if is_new {
                    self.cidr_count += 1;
                }
            }
        }
        Ok(())
    }

    /// Registers or replaces an `ASN`-keyed override entry (for fallback enrichment by `ASN`).
    pub fn insert_asn(&mut self, asn: u32, entry: GeoOverrideEntry) {
        self.asn_overrides.insert(asn, entry);
    }

    /// Performs longest-prefix matching for `ip` across IPv4 and IPv6 tries
    /// (including `::ffff:0:0/96` IPv4-mapped IPv6 addresses).
    #[must_use]
    pub fn lookup(&self, ip: IpAddr) -> Option<&GeoOverrideEntry> {
        match ip {
            IpAddr::V4(v4) => {
                let v4_match = self.lookup_v4_idx(v4);
                let v6_mapped = self
                    .lookup_v6_idx(v4.to_ipv6_mapped())
                    .filter(|&(plen, _)| plen >= 96);

                match (v4_match, v6_mapped) {
                    (Some((p4, idx4)), Some((p6, idx6))) => {
                        if p6 > 96 + p4 {
                            Some(&self.entries[idx6])
                        } else {
                            Some(&self.entries[idx4])
                        }
                    }
                    (Some((_, idx4)), None) => Some(&self.entries[idx4]),
                    (None, Some((_, idx6))) => Some(&self.entries[idx6]),
                    (None, None) => None,
                }
            }
            IpAddr::V6(v6) => {
                let v6_match = self.lookup_v6_idx(v6);
                let v4_match = v6.to_ipv4_mapped().and_then(|v4| self.lookup_v4_idx(v4));

                match (v6_match, v4_match) {
                    (Some((p6, idx6)), Some((p4, idx4))) => {
                        if 96 + p4 > p6 {
                            Some(&self.entries[idx4])
                        } else {
                            Some(&self.entries[idx6])
                        }
                    }
                    (Some((_, idx6)), None) => Some(&self.entries[idx6]),
                    (None, Some((_, idx4))) => Some(&self.entries[idx4]),
                    (None, None) => None,
                }
            }
        }
    }

    /// Looks up an optional `ASN`-level override entry.
    #[must_use]
    pub fn lookup_asn(&self, asn: u32) -> Option<&GeoOverrideEntry> {
        self.asn_overrides.get(&asn)
    }

    /// Returns the number of distinct `CIDR` prefixes stored in the trie.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.cidr_count
    }

    /// Returns `true` if no `CIDR` or `ASN` overrides are stored.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.cidr_count == 0 && self.asn_overrides.is_empty()
    }

    fn lookup_v4_idx(&self, addr: Ipv4Addr) -> Option<(u8, usize)> {
        lookup_bits(&self.v4_nodes, u128::from(u32::from(addr)) << 96, 32)
    }

    fn lookup_v6_idx(&self, addr: Ipv6Addr) -> Option<(u8, usize)> {
        lookup_bits(&self.v6_nodes, u128::from(addr), 128)
    }
}

fn insert_bits(nodes: &mut Vec<RadixNode>, bits: u128, prefix_len: u8, entry_idx: usize) -> bool {
    let mut curr = 0usize;
    for step in 0..prefix_len {
        let bit_idx = usize::from(((bits >> (127 - u32::from(step))) & 1) != 0);
        if let Some(next) = nodes[curr].children[bit_idx] {
            curr = next;
        } else {
            let next = nodes.len();
            nodes.push(RadixNode::default());
            nodes[curr].children[bit_idx] = Some(next);
            curr = next;
        }
    }
    let is_new = nodes[curr].entry_idx.is_none();
    nodes[curr].entry_idx = Some(entry_idx);
    is_new
}

fn lookup_bits(nodes: &[RadixNode], bits: u128, max_bits: u8) -> Option<(u8, usize)> {
    let mut curr = 0usize;
    let mut best: Option<(u8, usize)> = nodes[0].entry_idx.map(|idx| (0, idx));

    for step in 0..max_bits {
        let bit_idx = usize::from(((bits >> (127 - u32::from(step))) & 1) != 0);
        let Some(next) = nodes[curr].children[bit_idx] else {
            break;
        };
        curr = next;
        if let Some(idx) = nodes[curr].entry_idx {
            best = Some((step + 1, idx));
        }
    }

    best
}
