//! `SVCB` (Type 64) and `HTTPS` (Type 65) service binding records (`RFC 9460`).

use std::net::{Ipv4Addr, Ipv6Addr};

use crate::error::WireError;
use crate::name::{DnsName, decode_uncompressed_name};
use crate::types::RecordType;

/// Service binding `RDATA` shared by `SVCB` (`64`) and `HTTPS` (`65`) (`RFC 9460`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SvcbData {
    /// Service priority (`0` = `AliasMode`, `1..=65535` = `ServiceMode`).
    pub priority: u16,
    /// Target domain name (always encoded uncompressed per `RFC 9460` §2.2).
    pub target_name: DnsName,
    /// Service parameters (`SvcParams`).
    pub params: Vec<SvcbParam>,
}

/// Individual `SvcParam` entry in an [`SvcbData`] record (`RFC 9460`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SvcbParam {
    /// Mandatory parameter keys (`key = 0`).
    Mandatory(Vec<u16>),
    /// Supported `ALPN` protocol identifiers (`key = 1`).
    Alpn(Vec<String>),
    /// Disables fallback to default `ALPN` (`key = 2`, empty payload).
    NoDefaultAlpn,
    /// Alternative port (`key = 3`).
    Port(u16),
    /// `IPv4` address hints (`key = 4`).
    Ipv4Hint(Vec<Ipv4Addr>),
    /// Encrypted `ClientHello` config list (`key = 5`).
    Ech(Vec<u8>),
    /// `IPv6` address hints (`key = 6`).
    Ipv6Hint(Vec<Ipv6Addr>),
    /// Unknown or private-use parameter (`key`, raw value bytes).
    Unknown(u16, Vec<u8>),
}

impl SvcbParam {
    /// Returns the 16-bit `SvcParamKey` code for this parameter.
    #[must_use]
    pub const fn key(&self) -> u16 {
        match self {
            Self::Mandatory(_) => 0,
            Self::Alpn(_) => 1,
            Self::NoDefaultAlpn => 2,
            Self::Port(_) => 3,
            Self::Ipv4Hint(_) => 4,
            Self::Ech(_) => 5,
            Self::Ipv6Hint(_) => 6,
            Self::Unknown(key, _) => *key,
        }
    }

    fn encode_value(&self) -> Result<Vec<u8>, WireError> {
        let key = self.key();
        match self {
            Self::Mandatory(keys) => {
                if keys.is_empty() {
                    return Err(WireError::InvalidSvcbParam {
                        key,
                        reason: "mandatory list must not be empty".to_owned(),
                    });
                }
                let mut sorted = keys.clone();
                sorted.sort_unstable();
                let mut prev: Option<u16> = None;
                let mut out = Vec::with_capacity(sorted.len() * 2);
                for k in sorted {
                    if k == 0 {
                        return Err(WireError::InvalidSvcbParam {
                            key,
                            reason: "mandatory list must not contain key 0".to_owned(),
                        });
                    }
                    if prev == Some(k) {
                        return Err(WireError::InvalidSvcbParam {
                            key,
                            reason: format!("duplicate key {k} in mandatory list"),
                        });
                    }
                    prev = Some(k);
                    out.extend_from_slice(&k.to_be_bytes());
                }
                Ok(out)
            }
            Self::Alpn(protocols) => {
                if protocols.is_empty() {
                    return Err(WireError::InvalidSvcbParam {
                        key,
                        reason: "alpn list must not be empty".to_owned(),
                    });
                }
                let mut out = Vec::new();
                for proto in protocols {
                    let bytes = proto.as_bytes();
                    if bytes.is_empty() || bytes.len() > 255 {
                        return Err(WireError::InvalidSvcbParam {
                            key,
                            reason: format!("invalid ALPN identifier length {}", bytes.len()),
                        });
                    }
                    let len =
                        u8::try_from(bytes.len()).map_err(|_| WireError::InvalidSvcbParam {
                            key,
                            reason: "ALPN identifier too long".to_owned(),
                        })?;
                    out.push(len);
                    out.extend_from_slice(bytes);
                }
                Ok(out)
            }
            Self::NoDefaultAlpn => Ok(Vec::new()),
            Self::Port(port) => Ok(port.to_be_bytes().to_vec()),
            Self::Ipv4Hint(addrs) => {
                if addrs.is_empty() {
                    return Err(WireError::InvalidSvcbParam {
                        key,
                        reason: "ipv4hint must not be empty".to_owned(),
                    });
                }
                let mut out = Vec::with_capacity(addrs.len() * 4);
                for addr in addrs {
                    out.extend_from_slice(&addr.octets());
                }
                Ok(out)
            }
            Self::Ech(bytes) | Self::Unknown(_, bytes) => Ok(bytes.clone()),
            Self::Ipv6Hint(addrs) => {
                if addrs.is_empty() {
                    return Err(WireError::InvalidSvcbParam {
                        key,
                        reason: "ipv6hint must not be empty".to_owned(),
                    });
                }
                let mut out = Vec::with_capacity(addrs.len() * 16);
                for addr in addrs {
                    out.extend_from_slice(&addr.octets());
                }
                Ok(out)
            }
        }
    }

    fn decode_value(key: u16, data: &[u8]) -> Result<Self, WireError> {
        match key {
            0 => decode_mandatory(key, data),
            1 => decode_alpn(key, data),
            2 => {
                if !data.is_empty() {
                    return Err(WireError::InvalidSvcbParam {
                        key,
                        reason: "no-default-alpn must have zero-length value".to_owned(),
                    });
                }
                Ok(Self::NoDefaultAlpn)
            }
            3 => {
                if data.len() != 2 {
                    return Err(WireError::InvalidSvcbParam {
                        key,
                        reason: format!("port value must be 2 bytes, got {}", data.len()),
                    });
                }
                Ok(Self::Port(u16::from_be_bytes([data[0], data[1]])))
            }
            4 => {
                if data.is_empty() || !data.len().is_multiple_of(4) {
                    return Err(WireError::InvalidSvcbParam {
                        key,
                        reason: format!("invalid ipv4hint byte length {}", data.len()),
                    });
                }
                let addrs = data
                    .as_chunks::<4>()
                    .0
                    .iter()
                    .map(|c| Ipv4Addr::new(c[0], c[1], c[2], c[3]))
                    .collect();
                Ok(Self::Ipv4Hint(addrs))
            }
            5 => Ok(Self::Ech(data.to_vec())),
            6 => {
                if data.is_empty() || !data.len().is_multiple_of(16) {
                    return Err(WireError::InvalidSvcbParam {
                        key,
                        reason: format!("invalid ipv6hint byte length {}", data.len()),
                    });
                }
                let addrs = data
                    .as_chunks::<16>()
                    .0
                    .iter()
                    .map(|&arr| Ipv6Addr::from(arr))
                    .collect();
                Ok(Self::Ipv6Hint(addrs))
            }
            other => Ok(Self::Unknown(other, data.to_vec())),
        }
    }
}

fn decode_mandatory(key: u16, data: &[u8]) -> Result<SvcbParam, WireError> {
    if data.is_empty() || !data.len().is_multiple_of(2) {
        return Err(WireError::InvalidSvcbParam {
            key,
            reason: format!("invalid mandatory byte length {}", data.len()),
        });
    }
    let mut keys = Vec::with_capacity(data.len() / 2);
    let mut prev = 0u16;
    for chunk in data.as_chunks::<2>().0 {
        let k = u16::from_be_bytes([chunk[0], chunk[1]]);
        if k == 0 || k <= prev {
            return Err(WireError::InvalidSvcbParam {
                key,
                reason: "mandatory keys must be non-zero and strictly increasing".to_owned(),
            });
        }
        prev = k;
        keys.push(k);
    }
    Ok(SvcbParam::Mandatory(keys))
}

fn decode_alpn(key: u16, data: &[u8]) -> Result<SvcbParam, WireError> {
    if data.is_empty() {
        return Err(WireError::InvalidSvcbParam {
            key,
            reason: "alpn payload must not be empty".to_owned(),
        });
    }
    let mut protocols = Vec::new();
    let mut cursor = 0usize;
    while cursor < data.len() {
        let len = usize::from(data[cursor]);
        cursor += 1;
        if len == 0 {
            return Err(WireError::InvalidSvcbParam {
                key,
                reason: "empty ALPN identifier".to_owned(),
            });
        }
        let slice = data
            .get(cursor..cursor + len)
            .ok_or(WireError::UnexpectedEof)?;
        cursor += len;
        let s = String::from_utf8(slice.to_vec()).map_err(|_| WireError::InvalidSvcbParam {
            key,
            reason: "ALPN identifier is not valid UTF-8".to_owned(),
        })?;
        protocols.push(s);
    }
    Ok(SvcbParam::Alpn(protocols))
}

impl SvcbData {
    /// Decodes an `SVCB`/`HTTPS` `RDATA` slice (`RFC 9460` §2.2).
    ///
    /// # Errors
    ///
    /// Returns [`WireError`] on truncation, compressed `TargetName`, out-of-order/duplicate
    /// parameter keys, or malformed parameter values.
    pub fn decode(rdata: &[u8], rtype: RecordType) -> Result<Self, WireError> {
        if rdata.len() < 3 {
            return Err(WireError::UnexpectedEof);
        }
        let priority = u16::from_be_bytes([rdata[0], rdata[1]]);
        let (target_name, consumed) = decode_uncompressed_name(&rdata[2..])?;
        let mut cursor = 2 + consumed;

        let mut params = Vec::new();
        let mut prev_key: Option<u16> = None;
        while cursor < rdata.len() {
            let hdr = rdata
                .get(cursor..cursor + 4)
                .ok_or(WireError::UnexpectedEof)?;
            let key = u16::from_be_bytes([hdr[0], hdr[1]]);
            let val_len = usize::from(u16::from_be_bytes([hdr[2], hdr[3]]));
            cursor += 4;
            let val_data = rdata
                .get(cursor..cursor + val_len)
                .ok_or(WireError::UnexpectedEof)?;
            cursor += val_len;

            if let Some(prev) = prev_key
                && key <= prev
            {
                return Err(WireError::InvalidRData {
                    rtype,
                    reason: format!(
                        "SVCB parameter keys not strictly ascending ({prev} then {key})"
                    ),
                });
            }
            prev_key = Some(key);
            params.push(SvcbParam::decode_value(key, val_data)?);
        }

        Ok(Self {
            priority,
            target_name,
            params,
        })
    }

    /// Encodes `SVCB`/`HTTPS` `RDATA` with `TargetName` uncompressed and `SvcParams` sorted in
    /// strictly ascending key order (`RFC 9460` §2.2).
    ///
    /// # Errors
    ///
    /// Returns [`WireError`] on duplicate `SvcParam` keys or invalid parameter payloads.
    pub fn encode(&self, rtype: RecordType) -> Result<Vec<u8>, WireError> {
        let mut sorted: Vec<&SvcbParam> = self.params.iter().collect();
        sorted.sort_by_key(|p| p.key());

        let mut prev_key: Option<u16> = None;
        let mut out = Vec::with_capacity(2 + self.target_name.as_wire().len() + sorted.len() * 8);
        out.extend_from_slice(&self.priority.to_be_bytes());
        // RFC 9460 §2.2: TargetName MUST NOT be compressed.
        out.extend_from_slice(self.target_name.as_wire());

        for param in sorted {
            let key = param.key();
            if prev_key == Some(key) {
                return Err(WireError::InvalidRData {
                    rtype,
                    reason: format!("duplicate SVCB parameter key {key}"),
                });
            }
            prev_key = Some(key);
            let value = param.encode_value()?;
            let val_len = u16::try_from(value.len()).map_err(|_| WireError::InvalidSvcbParam {
                key,
                reason: format!("parameter value length {} exceeds 65535", value.len()),
            })?;
            out.extend_from_slice(&key.to_be_bytes());
            out.extend_from_slice(&val_len.to_be_bytes());
            out.extend_from_slice(&value);
        }
        Ok(out)
    }
}
