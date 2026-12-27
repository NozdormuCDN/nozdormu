//! DNS Resource Record `RDATA` variants, wire codec, and `RFC 4034` §6.2 canonical encoding.

use std::net::{Ipv4Addr, Ipv6Addr};

use crate::dnssec::{DnsKeyData, DsData, NsecData, RrsigData};
use crate::edns::Edns0Opt;
use crate::error::WireError;
use crate::name::{
    CompressionTable, DnsName, decode_compressed_name_with_limit, decode_uncompressed_name,
};
use crate::svcb::SvcbData;
use crate::types::RecordType;

/// Typed resource record payload (`RDATA`).
#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(clippy::upper_case_acronyms)]
pub enum RData {
    /// `IPv4` host address (`A`, type 1).
    A(Ipv4Addr),
    /// Authoritative nameserver (`NS`, type 2).
    NS(DnsName),
    /// Canonical name alias (`CNAME`, type 5).
    CNAME(DnsName),
    /// Start of a zone of authority (`SOA`, type 6).
    SOA {
        /// Primary nameserver (`MNAME`).
        mname: DnsName,
        /// Responsible mailbox (`RNAME`).
        rname: DnsName,
        /// Zone serial number.
        serial: u32,
        /// Refresh interval in seconds.
        refresh: u32,
        /// Retry interval in seconds.
        retry: u32,
        /// Expire limit in seconds.
        expire: u32,
        /// Minimum / negative caching `TTL` in seconds.
        minimum: u32,
    },
    /// Domain name pointer (`PTR`, type 12).
    PTR(DnsName),
    /// Mail exchange (`MX`, type 15).
    MX {
        /// Preference value (lower is preferred).
        preference: u16,
        /// Mail exchanger hostname.
        exchange: DnsName,
    },
    /// Text strings (`TXT`, type 16), stored as `<character-string>` octet segments.
    TXT(Vec<Vec<u8>>),
    /// `IPv6` host address (`AAAA`, type 28).
    AAAA(Ipv6Addr),
    /// Service locator (`SRV`, type 33, `RFC 2782`).
    SRV {
        /// Service priority.
        priority: u16,
        /// Relative weight.
        weight: u16,
        /// Target port.
        port: u16,
        /// Target hostname (never compressed per `RFC 2782`).
        target: DnsName,
    },
    /// `EDNS0` `OPT` pseudo-record (`OPT`, type 41, `RFC 6891`).
    OPT(Edns0Opt),
    /// Delegation signer (`DS`, type 43, `RFC 4034`).
    DS(DsData),
    /// `DNSSEC` signature (`RRSIG`, type 46, `RFC 4034`).
    RRSIG(RrsigData),
    /// Next secure record (`NSEC`, type 47, `RFC 4034`).
    NSEC(NsecData),
    /// `DNSSEC` public key (`DNSKEY`, type 48, `RFC 4034`).
    DNSKEY(DnsKeyData),
    /// Service binding (`SVCB`, type 64, `RFC 9460`).
    SVCB(SvcbData),
    /// `HTTPS` service binding (`HTTPS`, type 65, `RFC 9460`).
    HTTPS(SvcbData),
    /// Certification Authority Authorization (`CAA`, type 257, `RFC 8659`).
    CAA {
        /// Property flags byte.
        flags: u8,
        /// Property tag (`ASCII`, `1..=255` octets).
        tag: String,
        /// Property value octets.
        value: Vec<u8>,
    },
    /// Opaque `RDATA` for any unsupported `RRTYPE`.
    Unknown {
        /// Original record type code.
        rtype: RecordType,
        /// Raw `RDATA` octets.
        data: Vec<u8>,
    },
}

impl RData {
    /// Returns the [`RecordType`] corresponding to this `RDATA` variant.
    #[must_use]
    pub const fn record_type(&self) -> RecordType {
        match self {
            Self::A(_) => RecordType::A,
            Self::NS(_) => RecordType::NS,
            Self::CNAME(_) => RecordType::CNAME,
            Self::SOA { .. } => RecordType::SOA,
            Self::PTR(_) => RecordType::PTR,
            Self::MX { .. } => RecordType::MX,
            Self::TXT(_) => RecordType::TXT,
            Self::AAAA(_) => RecordType::AAAA,
            Self::SRV { .. } => RecordType::SRV,
            Self::OPT(_) => RecordType::OPT,
            Self::DS(_) => RecordType::DS,
            Self::RRSIG(_) => RecordType::RRSIG,
            Self::NSEC(_) => RecordType::NSEC,
            Self::DNSKEY(_) => RecordType::DNSKEY,
            Self::SVCB(_) => RecordType::SVCB,
            Self::HTTPS(_) => RecordType::HTTPS,
            Self::CAA { .. } => RecordType::CAA,
            Self::Unknown { rtype, .. } => *rtype,
        }
    }

    /// Constructs a [`RData::TXT`] payload by splitting `bytes` into `<= 255`-octet segments.
    #[must_use]
    pub fn txt_from_bytes(bytes: &[u8]) -> Self {
        if bytes.is_empty() {
            return Self::TXT(vec![Vec::new()]);
        }
        let segments = bytes.chunks(255).map(<[u8]>::to_vec).collect();
        Self::TXT(segments)
    }

    /// Constructs a [`RData::TXT`] payload from a `UTF-8` string, splitting at `255`-byte
    /// boundaries.
    #[must_use]
    pub fn txt_from_str(text: &str) -> Self {
        Self::txt_from_bytes(text.as_bytes())
    }

    /// Constructs a [`RData::CAA`] payload from a string tag and value.
    #[must_use]
    pub fn caa_str(flags: u8, tag: impl Into<String>, value: &str) -> Self {
        Self::CAA {
            flags,
            tag: tag.into(),
            value: value.as_bytes().to_vec(),
        }
    }

    /// Decodes `RDATA` of type `rtype` starting at `rdata_start` and spanning `rdlength` bytes
    /// within `packet`.
    ///
    /// Compression pointers inside `NS`, `CNAME`, `PTR`, `MX`, and `SOA` may reference prior bytes
    /// anywhere in `packet[12..cursor]`.
    ///
    /// # Errors
    ///
    /// Returns [`WireError`] if `rdata` is truncated, has unconsumed trailing bytes within
    /// `rdlength`, or fails type-specific validation.
    pub(crate) fn decode(
        packet: &[u8],
        rtype: RecordType,
        rdata_start: usize,
        rdlength: usize,
    ) -> Result<Self, WireError> {
        let rdata_end = rdata_start
            .checked_add(rdlength)
            .ok_or(WireError::UnexpectedEof)?;
        let slice = packet
            .get(rdata_start..rdata_end)
            .ok_or(WireError::UnexpectedEof)?;

        match rtype {
            RecordType::A => decode_a(rtype, slice),
            RecordType::AAAA => decode_aaaa(rtype, slice),
            RecordType::NS => {
                decode_single_compressed_name(packet, rdata_start, rdata_end, rtype).map(Self::NS)
            }
            RecordType::CNAME => {
                decode_single_compressed_name(packet, rdata_start, rdata_end, rtype)
                    .map(Self::CNAME)
            }
            RecordType::PTR => {
                decode_single_compressed_name(packet, rdata_start, rdata_end, rtype).map(Self::PTR)
            }
            RecordType::MX => decode_mx(packet, rdata_start, rdata_end, slice),
            RecordType::SOA => decode_soa(packet, rdata_start, rdata_end),
            RecordType::TXT => decode_txt(slice),
            RecordType::SRV => decode_srv(slice),
            RecordType::DS => Ok(Self::DS(DsData::decode(slice)?)),
            RecordType::RRSIG => Ok(Self::RRSIG(RrsigData::decode(slice)?)),
            RecordType::NSEC => Ok(Self::NSEC(NsecData::decode(slice)?)),
            RecordType::DNSKEY => Ok(Self::DNSKEY(DnsKeyData::decode(slice)?)),
            RecordType::SVCB => Ok(Self::SVCB(SvcbData::decode(slice, rtype)?)),
            RecordType::HTTPS => Ok(Self::HTTPS(SvcbData::decode(slice, rtype)?)),
            RecordType::CAA => decode_caa(slice),
            other => Ok(Self::Unknown {
                rtype: other,
                data: slice.to_vec(),
            }),
        }
    }

    /// Encodes this `RDATA` directly into `out`, using `comp` for compressible legacy `RRTYPE`s
    /// (`NS`, `CNAME`, `PTR`, `MX`, `SOA`).
    ///
    /// Note: `out` receives only the `RDATA` bytes (not `RDLENGTH`).
    pub(crate) fn encode_wire_into(
        &self,
        out: &mut Vec<u8>,
        comp: Option<&mut CompressionTable>,
        canonical: bool,
    ) -> Result<(), WireError> {
        match self {
            Self::A(ip) => out.extend_from_slice(&ip.octets()),
            Self::AAAA(ip) => out.extend_from_slice(&ip.octets()),
            Self::NS(name) | Self::CNAME(name) | Self::PTR(name) => {
                write_name(name, out, comp, canonical);
            }
            Self::MX {
                preference,
                exchange,
            } => {
                out.extend_from_slice(&preference.to_be_bytes());
                write_name(exchange, out, comp, canonical);
            }
            Self::SOA {
                mname,
                rname,
                serial,
                refresh,
                retry,
                expire,
                minimum,
            } => {
                if let Some(table) = comp {
                    write_name(mname, out, Some(table), canonical);
                    write_name(rname, out, Some(table), canonical);
                } else {
                    write_name(mname, out, None, canonical);
                    write_name(rname, out, None, canonical);
                }
                out.extend_from_slice(&serial.to_be_bytes());
                out.extend_from_slice(&refresh.to_be_bytes());
                out.extend_from_slice(&retry.to_be_bytes());
                out.extend_from_slice(&expire.to_be_bytes());
                out.extend_from_slice(&minimum.to_be_bytes());
            }
            Self::TXT(segments) => {
                if segments.is_empty() {
                    out.push(0);
                } else {
                    for seg in segments {
                        if seg.is_empty() {
                            out.push(0);
                        } else {
                            for chunk in seg.chunks(255) {
                                let len = u8::try_from(chunk.len()).unwrap_or(255);
                                out.push(len);
                                out.extend_from_slice(chunk);
                            }
                        }
                    }
                }
            }
            Self::SRV {
                priority,
                weight,
                port,
                target,
            } => {
                out.extend_from_slice(&priority.to_be_bytes());
                out.extend_from_slice(&weight.to_be_bytes());
                out.extend_from_slice(&port.to_be_bytes());
                if canonical {
                    out.extend_from_slice(&target.canonical_wire());
                } else {
                    out.extend_from_slice(target.as_wire());
                }
            }
            Self::OPT(opt) => {
                out.extend_from_slice(&opt.encode_rdata()?);
            }
            Self::DS(ds) => out.extend_from_slice(&ds.encode()),
            Self::RRSIG(rrsig) => out.extend_from_slice(&rrsig.encode(canonical)),
            Self::NSEC(nsec) => out.extend_from_slice(&nsec.encode(canonical)),
            Self::DNSKEY(dnskey) => out.extend_from_slice(&dnskey.encode()),
            Self::SVCB(svcb) => out.extend_from_slice(&svcb.encode(RecordType::SVCB)?),
            Self::HTTPS(svcb) => out.extend_from_slice(&svcb.encode(RecordType::HTTPS)?),
            Self::CAA { flags, tag, value } => {
                let tag_bytes = tag.as_bytes();
                if tag_bytes.is_empty() || tag_bytes.len() > 255 || !tag.is_ascii() {
                    return Err(WireError::InvalidRData {
                        rtype: RecordType::CAA,
                        reason: "CAA tag must be 1..=255 ASCII octets".to_owned(),
                    });
                }
                let tag_len =
                    u8::try_from(tag_bytes.len()).map_err(|_| WireError::InvalidRData {
                        rtype: RecordType::CAA,
                        reason: "CAA tag length exceeds 255".to_owned(),
                    })?;
                out.push(*flags);
                out.push(tag_len);
                out.extend_from_slice(tag_bytes);
                out.extend_from_slice(value);
            }
            Self::Unknown { data, .. } => out.extend_from_slice(data),
        }
        Ok(())
    }
}

fn write_name(
    name: &DnsName,
    out: &mut Vec<u8>,
    comp: Option<&mut CompressionTable>,
    canonical: bool,
) {
    if canonical {
        out.extend_from_slice(&name.canonical_wire());
    } else if let Some(table) = comp {
        table.write_compressed(name, out);
    } else {
        out.extend_from_slice(name.as_wire());
    }
}

fn decode_a(rtype: RecordType, slice: &[u8]) -> Result<RData, WireError> {
    if slice.len() != 4 {
        return Err(WireError::InvalidRData {
            rtype,
            reason: format!("A record must be 4 bytes, got {}", slice.len()),
        });
    }
    Ok(RData::A(Ipv4Addr::new(
        slice[0], slice[1], slice[2], slice[3],
    )))
}

fn decode_aaaa(rtype: RecordType, slice: &[u8]) -> Result<RData, WireError> {
    if slice.len() != 16 {
        return Err(WireError::InvalidRData {
            rtype,
            reason: format!("AAAA record must be 16 bytes, got {}", slice.len()),
        });
    }
    let mut arr = [0u8; 16];
    arr.copy_from_slice(slice);
    Ok(RData::AAAA(Ipv6Addr::from(arr)))
}

fn decode_single_compressed_name(
    packet: &[u8],
    rdata_start: usize,
    rdata_end: usize,
    rtype: RecordType,
) -> Result<DnsName, WireError> {
    let (name, end) = decode_compressed_name_with_limit(packet, rdata_start, rdata_end)?;
    if end != rdata_end {
        return Err(WireError::InvalidRData {
            rtype,
            reason: format!("trailing bytes in {rtype} RDATA"),
        });
    }
    Ok(name)
}

fn decode_mx(
    packet: &[u8],
    rdata_start: usize,
    rdata_end: usize,
    slice: &[u8],
) -> Result<RData, WireError> {
    if slice.len() < 3 {
        return Err(WireError::UnexpectedEof);
    }
    let preference = u16::from_be_bytes([slice[0], slice[1]]);
    let (exchange, end) = decode_compressed_name_with_limit(packet, rdata_start + 2, rdata_end)?;
    if end != rdata_end {
        return Err(WireError::InvalidRData {
            rtype: RecordType::MX,
            reason: "trailing bytes in MX RDATA".to_owned(),
        });
    }
    Ok(RData::MX {
        preference,
        exchange,
    })
}

fn decode_soa(packet: &[u8], rdata_start: usize, rdata_end: usize) -> Result<RData, WireError> {
    let (mname, cursor) = decode_compressed_name_with_limit(packet, rdata_start, rdata_end)?;
    let (rname, cursor) = decode_compressed_name_with_limit(packet, cursor, rdata_end)?;
    if cursor + 20 != rdata_end {
        return Err(WireError::InvalidRData {
            rtype: RecordType::SOA,
            reason: "SOA RDATA must end with 20-byte timers".to_owned(),
        });
    }
    let t = packet
        .get(cursor..rdata_end)
        .ok_or(WireError::UnexpectedEof)?;
    Ok(RData::SOA {
        mname,
        rname,
        serial: u32::from_be_bytes([t[0], t[1], t[2], t[3]]),
        refresh: u32::from_be_bytes([t[4], t[5], t[6], t[7]]),
        retry: u32::from_be_bytes([t[8], t[9], t[10], t[11]]),
        expire: u32::from_be_bytes([t[12], t[13], t[14], t[15]]),
        minimum: u32::from_be_bytes([t[16], t[17], t[18], t[19]]),
    })
}

fn decode_txt(slice: &[u8]) -> Result<RData, WireError> {
    if slice.is_empty() {
        return Err(WireError::InvalidRData {
            rtype: RecordType::TXT,
            reason: "TXT RDATA must contain at least one character-string".to_owned(),
        });
    }
    let mut segments = Vec::new();
    let mut cursor = 0usize;
    while cursor < slice.len() {
        let len = usize::from(slice[cursor]);
        cursor += 1;
        let seg = slice
            .get(cursor..cursor + len)
            .ok_or(WireError::UnexpectedEof)?;
        segments.push(seg.to_vec());
        cursor += len;
    }
    Ok(RData::TXT(segments))
}

fn decode_srv(slice: &[u8]) -> Result<RData, WireError> {
    if slice.len() < 7 {
        return Err(WireError::UnexpectedEof);
    }
    let priority = u16::from_be_bytes([slice[0], slice[1]]);
    let weight = u16::from_be_bytes([slice[2], slice[3]]);
    let port = u16::from_be_bytes([slice[4], slice[5]]);
    let (target, consumed) = decode_uncompressed_name(&slice[6..])?;
    if 6 + consumed != slice.len() {
        return Err(WireError::InvalidRData {
            rtype: RecordType::SRV,
            reason: "trailing bytes in SRV RDATA".to_owned(),
        });
    }
    Ok(RData::SRV {
        priority,
        weight,
        port,
        target,
    })
}

fn decode_caa(slice: &[u8]) -> Result<RData, WireError> {
    if slice.len() < 2 {
        return Err(WireError::UnexpectedEof);
    }
    let flags = slice[0];
    let tag_len = usize::from(slice[1]);
    if tag_len == 0 {
        return Err(WireError::InvalidRData {
            rtype: RecordType::CAA,
            reason: "CAA tag length must be >= 1".to_owned(),
        });
    }
    let tag_bytes = slice.get(2..2 + tag_len).ok_or(WireError::UnexpectedEof)?;
    let tag = String::from_utf8(tag_bytes.to_vec()).map_err(|_| WireError::InvalidRData {
        rtype: RecordType::CAA,
        reason: "CAA tag is not valid UTF-8/ASCII".to_owned(),
    })?;
    if !tag.is_ascii() {
        return Err(WireError::InvalidRData {
            rtype: RecordType::CAA,
            reason: "CAA tag must be ASCII".to_owned(),
        });
    }
    let value = slice[2 + tag_len..].to_vec();
    Ok(RData::CAA { flags, tag, value })
}

/// Encodes `rdata` into `RFC 4034` §6.2 canonical uncompressed wire form (`DNSSEC` signing/hashing).
///
/// Embedded domain names in `NS`, `CNAME`, `PTR`, `MX`, `SOA`, `SRV`, `RRSIG`, and `NSEC` are
/// lowercased (`ASCII`) and never compressed; `SVCB`/`HTTPS` `SvcParams` are sorted by key and
/// `TargetName` is uncompressed.
///
/// # Errors
///
/// Returns [`WireError`] if the `RDATA` contains invalid fields (for example duplicate `SVCB` keys).
pub fn try_encode_canonical_rdata(rdata: &RData) -> Result<Vec<u8>, WireError> {
    let mut out = Vec::new();
    rdata.encode_wire_into(&mut out, None, true)?;
    Ok(out)
}

/// Encodes `rdata` into `RFC 4034` §6.2 canonical uncompressed wire form (`DNSSEC` signing/hashing).
///
/// For fallible validation of malformed `RDATA`, prefer [`try_encode_canonical_rdata`].
#[must_use]
pub fn encode_canonical_rdata(rdata: &RData) -> Vec<u8> {
    try_encode_canonical_rdata(rdata).unwrap_or_default()
}
