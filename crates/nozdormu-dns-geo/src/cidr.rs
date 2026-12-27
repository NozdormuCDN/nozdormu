//! Shared `CIDR` prefix parsing and bit-masking helpers.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::str::FromStr;

use crate::error::GeoError;

/// Parsed and network-masked IPv4 or IPv6 `CIDR` prefix.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) enum IpPrefix {
    /// IPv4 network prefix (`addr_bits` masked to `prefix_len`, `0..=32`).
    V4 { network: u32, prefix_len: u8 },
    /// IPv6 network prefix (`addr_bits` masked to `prefix_len`, `0..=128`).
    V6 { network: u128, prefix_len: u8 },
}

impl IpPrefix {
    pub(crate) fn from_v4(addr: Ipv4Addr, prefix_len: u8) -> Result<Self, GeoError> {
        if prefix_len > 32 {
            return Err(GeoError::InvalidCidr {
                cidr: format!("{addr}/{prefix_len}"),
                reason: "IPv4 prefix length must be <= 32".to_owned(),
            });
        }
        let mask = if prefix_len == 0 {
            0
        } else {
            u32::MAX << (32 - u32::from(prefix_len))
        };
        Ok(Self::V4 {
            network: u32::from(addr) & mask,
            prefix_len,
        })
    }

    pub(crate) fn from_v6(addr: Ipv6Addr, prefix_len: u8) -> Result<Self, GeoError> {
        if prefix_len > 128 {
            return Err(GeoError::InvalidCidr {
                cidr: format!("{addr}/{prefix_len}"),
                reason: "IPv6 prefix length must be <= 128".to_owned(),
            });
        }
        let mask = if prefix_len == 0 {
            0
        } else {
            u128::MAX << (128 - u32::from(prefix_len))
        };
        Ok(Self::V6 {
            network: u128::from(addr) & mask,
            prefix_len,
        })
    }

    pub(crate) fn parse(cidr: &str) -> Result<Self, GeoError> {
        let trimmed = cidr.trim();
        let (addr_str, prefix_str) =
            trimmed
                .split_once('/')
                .ok_or_else(|| GeoError::InvalidCidr {
                    cidr: cidr.to_owned(),
                    reason: "missing '/prefix_len'".to_owned(),
                })?;
        let ip = IpAddr::from_str(addr_str).map_err(|e| GeoError::InvalidCidr {
            cidr: cidr.to_owned(),
            reason: format!("invalid IP address: {e}"),
        })?;
        let prefix_len: u8 = prefix_str.parse().map_err(|e| GeoError::InvalidCidr {
            cidr: cidr.to_owned(),
            reason: format!("invalid prefix length: {e}"),
        })?;

        match ip {
            IpAddr::V4(v4) => Self::from_v4(v4, prefix_len),
            IpAddr::V6(v6) => Self::from_v6(v6, prefix_len),
        }
    }
}
