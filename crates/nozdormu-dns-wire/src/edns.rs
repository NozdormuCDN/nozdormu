//! `EDNS0` `OPT` pseudo-record (`RFC 6891`), Client Subnet (`ECS`, `RFC 7871`), and
//! Interoperable `DNS` Cookies (`RFC 7873` / `RFC 9018`).

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::error::WireError;
use crate::types::RecordType;

/// `EDNS0` option code for Client Subnet (`RFC 7871`).
pub const EDNS_OPT_ECS: u16 = 8;

/// `EDNS0` option code for `DNS` Cookies (`RFC 7873` / `RFC 9018`).
pub const EDNS_OPT_COOKIE: u16 = 10;

/// `EDNS0` option code for Padding (`RFC 7830`).
pub const EDNS_OPT_PADDING: u16 = 12;

/// Fixed byte length of a `DNS` Client Cookie (`8` octets, `RFC 7873` §4).
pub const DNS_CLIENT_COOKIE_LEN: usize = 8;

/// Minimum byte length of a `DNS` Server Cookie when present (`8` octets, `RFC 7873` §4).
pub const DNS_MIN_SERVER_COOKIE_LEN: usize = 8;

/// Maximum byte length of a `DNS` Server Cookie (`32` octets, `RFC 7873` §4).
pub const DNS_MAX_SERVER_COOKIE_LEN: usize = 32;

/// Standard byte length of an `RFC 9018` interoperable `DNS` Server Cookie (`16` octets).
pub const DNS_RFC9018_SERVER_COOKIE_LEN: usize = 16;

/// `EDNS0` `OPT` pseudo-record (`RFC 6891` §6.1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Edns0Opt {
    /// Requestor/responder maximum `UDP` payload size (encoded in the `OPT` `CLASS` field).
    pub udp_payload_size: u16,
    /// Upper 8 bits of the extended 12-bit `RCODE`.
    pub extended_rcode: u8,
    /// `EDNS` version (`0` for `EDNS0`).
    pub version: u8,
    /// DNSSEC OK (`DO`) bit (`0x8000` in `OPT` `TTL` flags).
    pub do_bit: bool,
    /// Variable list of `EDNS0` options.
    pub options: Vec<EdnsOption>,
}

impl Default for Edns0Opt {
    fn default() -> Self {
        Self {
            udp_payload_size: 1232,
            extended_rcode: 0,
            version: 0,
            do_bit: false,
            options: Vec::new(),
        }
    }
}

impl Edns0Opt {
    /// Creates a standard `EDNS0` `OPT` record with `version = 0` and empty options.
    #[must_use]
    pub const fn new(udp_payload_size: u16, do_bit: bool) -> Self {
        Self {
            udp_payload_size,
            extended_rcode: 0,
            version: 0,
            do_bit,
            options: Vec::new(),
        }
    }

    /// Returns the first [`ClientSubnet`] (`ECS`) option, if present.
    #[must_use]
    pub fn client_subnet(&self) -> Option<&ClientSubnet> {
        self.options.iter().find_map(|opt| match opt {
            EdnsOption::ClientSubnet(ecs) => Some(ecs),
            _ => None,
        })
    }

    /// Returns the first [`DnsCookie`] option, if present.
    #[must_use]
    pub fn cookie(&self) -> Option<&DnsCookie> {
        self.options.iter().find_map(|opt| match opt {
            EdnsOption::Cookie(cookie) => Some(cookie),
            _ => None,
        })
    }

    /// Decodes an `OPT` record from its `CLASS` (`udp_payload_size`), 32-bit `TTL`, and `RDATA`.
    ///
    /// # Errors
    ///
    /// Returns [`WireError`] if option framing or an inner `ECS` / `Cookie` option is malformed.
    pub fn decode_parts(udp_payload_size: u16, ttl: u32, rdata: &[u8]) -> Result<Self, WireError> {
        let ttl_bytes = ttl.to_be_bytes();
        let extended_rcode = ttl_bytes[0];
        let version = ttl_bytes[1];
        let flags = u16::from_be_bytes([ttl_bytes[2], ttl_bytes[3]]);
        let do_bit = (flags & 0x8000) != 0;

        let mut options = Vec::new();
        let mut cursor = 0usize;
        while cursor < rdata.len() {
            let hdr = rdata
                .get(cursor..cursor + 4)
                .ok_or(WireError::UnexpectedEof)?;
            let code = u16::from_be_bytes([hdr[0], hdr[1]]);
            let opt_len = usize::from(u16::from_be_bytes([hdr[2], hdr[3]]));
            cursor += 4;
            let opt_data = rdata
                .get(cursor..cursor + opt_len)
                .ok_or(WireError::UnexpectedEof)?;
            cursor += opt_len;

            let option = match code {
                EDNS_OPT_ECS => EdnsOption::ClientSubnet(ClientSubnet::decode(opt_data)?),
                EDNS_OPT_COOKIE => EdnsOption::Cookie(DnsCookie::decode(opt_data)?),
                EDNS_OPT_PADDING => EdnsOption::Padding(opt_data.to_vec()),
                other => EdnsOption::Unknown {
                    code: other,
                    data: opt_data.to_vec(),
                },
            };
            options.push(option);
        }

        Ok(Self {
            udp_payload_size,
            extended_rcode,
            version,
            do_bit,
            options,
        })
    }

    /// Encodes the `RDATA` bytes of this `OPT` record.
    ///
    /// # Errors
    ///
    /// Returns [`WireError`] if any option (such as [`ClientSubnet`]) fails validation or exceeds
    /// `65535` bytes.
    pub fn encode_rdata(&self) -> Result<Vec<u8>, WireError> {
        let mut out = Vec::new();
        for option in &self.options {
            match option {
                EdnsOption::ClientSubnet(ecs) => {
                    let mut buf = [0u8; 24];
                    let n = ecs.encode_option_into_slice(&mut buf)?;
                    out.extend_from_slice(&buf[..n]);
                }
                EdnsOption::Cookie(cookie) => {
                    let mut buf = [0u8; 44];
                    let n = cookie.encode_option_into_slice(&mut buf);
                    out.extend_from_slice(&buf[..n]);
                }
                EdnsOption::Padding(pad) => {
                    let len = u16::try_from(pad.len()).map_err(|_| WireError::InvalidRData {
                        rtype: RecordType::OPT,
                        reason: format!(
                            "EDNS option {EDNS_OPT_PADDING} length {} exceeds 65535",
                            pad.len()
                        ),
                    })?;
                    out.extend_from_slice(&EDNS_OPT_PADDING.to_be_bytes());
                    out.extend_from_slice(&len.to_be_bytes());
                    out.extend_from_slice(pad);
                }
                EdnsOption::Unknown { code, data } => {
                    let len = u16::try_from(data.len()).map_err(|_| WireError::InvalidRData {
                        rtype: RecordType::OPT,
                        reason: format!("EDNS option {code} length {} exceeds 65535", data.len()),
                    })?;
                    out.extend_from_slice(&code.to_be_bytes());
                    out.extend_from_slice(&len.to_be_bytes());
                    out.extend_from_slice(data);
                }
            }
        }
        Ok(out)
    }

    /// Computes the 32-bit `TTL` header field for this `OPT` record.
    #[must_use]
    pub const fn wire_ttl(&self, extended_rcode_override: Option<u8>) -> u32 {
        let ext = match extended_rcode_override {
            Some(v) => v,
            None => self.extended_rcode,
        };
        let flags: u16 = if self.do_bit { 0x8000 } else { 0 };
        let [f0, f1] = flags.to_be_bytes();
        u32::from_be_bytes([ext, self.version, f0, f1])
    }

    /// Encodes the full `OPT` resource record (root owner `.`, `TYPE=41`, `CLASS=udp_payload_size`,
    /// `TTL`, `RDLENGTH`, `RDATA`).
    ///
    /// # Errors
    ///
    /// Returns [`WireError`] if `RDATA` encoding fails or total `RDLENGTH` exceeds `65535`.
    pub fn encode_record_into(
        &self,
        out: &mut Vec<u8>,
        extended_rcode_override: Option<u8>,
    ) -> Result<(), WireError> {
        // Owner: root `.`
        out.push(0);
        // Type: OPT (41)
        out.extend_from_slice(&RecordType::OPT.to_u16().to_be_bytes());
        // Class: UDP payload size
        out.extend_from_slice(&self.udp_payload_size.to_be_bytes());
        // TTL: extended_rcode | version | DO | Z
        out.extend_from_slice(&self.wire_ttl(extended_rcode_override).to_be_bytes());
        if self.options.is_empty() {
            out.extend_from_slice(&0u16.to_be_bytes());
            return Ok(());
        }
        let rdlen_pos = out.len();
        out.extend_from_slice(&0u16.to_be_bytes());
        let rdata_start = out.len();
        for option in &self.options {
            match option {
                EdnsOption::ClientSubnet(ecs) => {
                    let mut buf = [0u8; 24];
                    let n = ecs.encode_option_into_slice(&mut buf)?;
                    out.extend_from_slice(&buf[..n]);
                }
                EdnsOption::Cookie(cookie) => {
                    let mut buf = [0u8; 44];
                    let n = cookie.encode_option_into_slice(&mut buf);
                    out.extend_from_slice(&buf[..n]);
                }
                EdnsOption::Padding(pad) => {
                    let len = u16::try_from(pad.len()).map_err(|_| WireError::InvalidRData {
                        rtype: RecordType::OPT,
                        reason: format!(
                            "EDNS option {EDNS_OPT_PADDING} length {} exceeds 65535",
                            pad.len()
                        ),
                    })?;
                    out.extend_from_slice(&EDNS_OPT_PADDING.to_be_bytes());
                    out.extend_from_slice(&len.to_be_bytes());
                    out.extend_from_slice(pad);
                }
                EdnsOption::Unknown { code, data } => {
                    let len = u16::try_from(data.len()).map_err(|_| WireError::InvalidRData {
                        rtype: RecordType::OPT,
                        reason: format!("EDNS option {code} length {} exceeds 65535", data.len()),
                    })?;
                    out.extend_from_slice(&code.to_be_bytes());
                    out.extend_from_slice(&len.to_be_bytes());
                    out.extend_from_slice(data);
                }
            }
        }
        let rdata_len = out.len() - rdata_start;
        let rdlen = u16::try_from(rdata_len).map_err(|_| WireError::InvalidRData {
            rtype: RecordType::OPT,
            reason: format!("OPT RDATA length {rdata_len} exceeds 65535"),
        })?;
        let [b0, b1] = rdlen.to_be_bytes();
        out[rdlen_pos] = b0;
        out[rdlen_pos + 1] = b1;
        Ok(())
    }
}

/// Individual `EDNS0` option carried inside an [`Edns0Opt`] record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EdnsOption {
    /// `EDNS0` Client Subnet (`ECS`, option code `8`, `RFC 7871`).
    ClientSubnet(ClientSubnet),
    /// `EDNS0` `DNS` Cookie (`option code 10`, `RFC 7873` / `RFC 9018`).
    Cookie(DnsCookie),
    /// `EDNS0` Padding (`option code 12`, `RFC 7830`).
    Padding(Vec<u8>),
    /// Unknown or custom `EDNS0` option.
    Unknown {
        /// 16-bit `EDNS` option code.
        code: u16,
        /// Raw option payload.
        data: Vec<u8>,
    },
}

/// Stack-inline `EDNS0` `DNS` Cookie option (`RFC 7873` / `RFC 9018`, option code `10`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct DnsCookie {
    /// Fixed 8-octet Client Cookie.
    pub client: [u8; DNS_CLIENT_COOKIE_LEN],
    server_buf: [u8; DNS_MAX_SERVER_COOKIE_LEN],
    server_len: u8,
}

impl DnsCookie {
    /// Creates a client-only [`DnsCookie`] (`8` octets, no Server Cookie).
    #[must_use]
    pub const fn new_client(client: [u8; DNS_CLIENT_COOKIE_LEN]) -> Self {
        Self {
            client,
            server_buf: [0u8; DNS_MAX_SERVER_COOKIE_LEN],
            server_len: 0,
        }
    }

    /// Creates a [`DnsCookie`] carrying both an 8-octet Client Cookie and a `16`-octet
    /// `RFC 9018` interoperable Server Cookie.
    #[must_use]
    pub const fn with_rfc9018_server(
        client: [u8; DNS_CLIENT_COOKIE_LEN],
        server: [u8; DNS_RFC9018_SERVER_COOKIE_LEN],
    ) -> Self {
        let mut server_buf = [0u8; DNS_MAX_SERVER_COOKIE_LEN];
        let mut idx = 0;
        while idx < DNS_RFC9018_SERVER_COOKIE_LEN {
            server_buf[idx] = server[idx];
            idx += 1;
        }
        Self {
            client,
            server_buf,
            server_len: 16,
        }
    }

    /// Creates a [`DnsCookie`] with an arbitrary `8..=32` octet Server Cookie.
    ///
    /// # Errors
    ///
    /// Returns [`WireError::InvalidRData`] if `server` is non-empty and outside `8..=32` octets.
    pub fn with_server_bytes(
        client: [u8; DNS_CLIENT_COOKIE_LEN],
        server: &[u8],
    ) -> Result<Self, WireError> {
        if server.is_empty() {
            return Ok(Self::new_client(client));
        }
        if server.len() < DNS_MIN_SERVER_COOKIE_LEN || server.len() > DNS_MAX_SERVER_COOKIE_LEN {
            return Err(WireError::InvalidRData {
                rtype: RecordType::OPT,
                reason: format!(
                    "DNS Server Cookie length {} must be within 8..=32 octets",
                    server.len()
                ),
            });
        }
        let mut server_buf = [0u8; DNS_MAX_SERVER_COOKIE_LEN];
        server_buf[..server.len()].copy_from_slice(server);
        let server_len = u8::try_from(server.len()).unwrap_or(0);
        Ok(Self {
            client,
            server_buf,
            server_len,
        })
    }

    /// Returns the Server Cookie slice (`8..=32` octets), or `None` if only a Client Cookie is present.
    #[must_use]
    pub fn server(&self) -> Option<&[u8]> {
        if self.server_len == 0 {
            None
        } else {
            Some(&self.server_buf[..usize::from(self.server_len)])
        }
    }

    /// Returns the encoded payload byte length (`8` or `16..=40`).
    #[must_use]
    pub const fn wire_payload_len(&self) -> usize {
        DNS_CLIENT_COOKIE_LEN + (self.server_len as usize)
    }

    /// Decodes a `DNS` Cookie option payload (`RFC 7873` §4: length must be `8` or `16..=40`).
    ///
    /// # Errors
    ///
    /// Returns [`WireError::InvalidRData`] if `bytes.len()` is `< 8`, in `9..=15`, or `> 40`.
    pub fn decode(bytes: &[u8]) -> Result<Self, WireError> {
        if bytes.len() < DNS_CLIENT_COOKIE_LEN {
            return Err(WireError::InvalidRData {
                rtype: RecordType::OPT,
                reason: format!(
                    "DNS Cookie option payload too short ({} < 8 octets)",
                    bytes.len()
                ),
            });
        }
        let mut client = [0u8; DNS_CLIENT_COOKIE_LEN];
        client.copy_from_slice(&bytes[..DNS_CLIENT_COOKIE_LEN]);
        let rest = &bytes[DNS_CLIENT_COOKIE_LEN..];
        Self::with_server_bytes(client, rest)
    }

    /// Encodes the full 4-byte option header (`code=10`, `len`) + Cookie payload into `out`.
    #[must_use]
    pub fn encode_option_into_slice(&self, out: &mut [u8; 44]) -> usize {
        let payload_len = self.wire_payload_len();
        let opt_len = u16::try_from(payload_len).unwrap_or(0);
        out[0..2].copy_from_slice(&EDNS_OPT_COOKIE.to_be_bytes());
        out[2..4].copy_from_slice(&opt_len.to_be_bytes());
        out[4..12].copy_from_slice(&self.client);
        let srv_len = usize::from(self.server_len);
        if srv_len > 0 {
            out[12..12 + srv_len].copy_from_slice(&self.server_buf[..srv_len]);
        }
        4 + payload_len
    }
}

/// `EDNS0` Client Subnet (`ECS`) option (`RFC 7871`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ClientSubnet {
    /// Client network address (`IPv4` or `IPv6`, host bits zeroed past `source_prefix_len`).
    pub address: IpAddr,
    /// Number of significant address bits provided by the client/resolver.
    pub source_prefix_len: u8,
    /// Number of significant address bits covered by the authoritative answer.
    pub scope_prefix_len: u8,
}

impl ClientSubnet {
    /// Creates a validated [`ClientSubnet`] with host bits beyond `source_prefix_len` masked to zero.
    ///
    /// # Errors
    ///
    /// Returns [`WireError::InvalidPrefixLen`] if `source_prefix_len` or `scope_prefix_len`
    /// exceeds `32` for `IPv4` or `128` for `IPv6`.
    pub fn new(
        address: IpAddr,
        source_prefix_len: u8,
        scope_prefix_len: u8,
    ) -> Result<Self, WireError> {
        validate_prefix_lens(address, source_prefix_len, scope_prefix_len)?;
        let masked = mask_ip(address, source_prefix_len);
        Ok(Self {
            address: masked,
            source_prefix_len,
            scope_prefix_len,
        })
    }

    /// Decodes an `ECS` option payload (`RFC 7871` §6).
    ///
    /// # Errors
    ///
    /// Returns [`WireError`] on invalid address family, out-of-range prefix lengths, or mismatched
    /// truncated address length.
    pub fn decode(bytes: &[u8]) -> Result<Self, WireError> {
        if bytes.len() < 4 {
            return Err(WireError::UnexpectedEof);
        }
        let family = u16::from_be_bytes([bytes[0], bytes[1]]);
        let source_prefix_len = bytes[2];
        let scope_prefix_len = bytes[3];
        let addr_slice = &bytes[4..];

        match family {
            1 => {
                if source_prefix_len > 32 {
                    return Err(WireError::InvalidPrefixLen {
                        family: "IPv4",
                        prefix_len: source_prefix_len,
                    });
                }
                if scope_prefix_len > 32 {
                    return Err(WireError::InvalidPrefixLen {
                        family: "IPv4",
                        prefix_len: scope_prefix_len,
                    });
                }
                let expected_bytes = usize::from(source_prefix_len.div_ceil(8));
                if addr_slice.len() != expected_bytes {
                    return Err(WireError::InvalidRData {
                        rtype: RecordType::OPT,
                        reason: format!(
                            "ECS IPv4 address length {} does not match prefix_len {} (expected {})",
                            addr_slice.len(),
                            source_prefix_len,
                            expected_bytes
                        ),
                    });
                }
                let mut octets = [0u8; 4];
                octets[..expected_bytes].copy_from_slice(addr_slice);
                let masked = mask_ipv4(Ipv4Addr::from(octets), source_prefix_len);
                Ok(Self {
                    address: IpAddr::V4(masked),
                    source_prefix_len,
                    scope_prefix_len,
                })
            }
            2 => {
                if source_prefix_len > 128 {
                    return Err(WireError::InvalidPrefixLen {
                        family: "IPv6",
                        prefix_len: source_prefix_len,
                    });
                }
                if scope_prefix_len > 128 {
                    return Err(WireError::InvalidPrefixLen {
                        family: "IPv6",
                        prefix_len: scope_prefix_len,
                    });
                }
                let expected_bytes = usize::from(source_prefix_len.div_ceil(8));
                if addr_slice.len() != expected_bytes {
                    return Err(WireError::InvalidRData {
                        rtype: RecordType::OPT,
                        reason: format!(
                            "ECS IPv6 address length {} does not match prefix_len {} (expected {})",
                            addr_slice.len(),
                            source_prefix_len,
                            expected_bytes
                        ),
                    });
                }
                let mut octets = [0u8; 16];
                octets[..expected_bytes].copy_from_slice(addr_slice);
                let masked = mask_ipv6(Ipv6Addr::from(octets), source_prefix_len);
                Ok(Self {
                    address: IpAddr::V6(masked),
                    source_prefix_len,
                    scope_prefix_len,
                })
            }
            other => Err(WireError::InvalidAddressFamily(other)),
        }
    }

    /// Encodes the full 4-byte `EDNS0` option header (`code=8`, `len`) + `ECS` payload into `out`
    /// without heap allocation.
    ///
    /// # Errors
    ///
    /// Returns [`WireError::InvalidPrefixLen`] if prefix lengths exceed the address family limit.
    pub fn encode_option_into_slice(&self, out: &mut [u8; 24]) -> Result<usize, WireError> {
        validate_prefix_lens(self.address, self.source_prefix_len, self.scope_prefix_len)?;
        let byte_count = usize::from(self.source_prefix_len.div_ceil(8));
        let payload_len = u16::try_from(4 + byte_count).unwrap_or(0);
        out[0..2].copy_from_slice(&EDNS_OPT_ECS.to_be_bytes());
        out[2..4].copy_from_slice(&payload_len.to_be_bytes());
        match self.address {
            IpAddr::V4(v4) => {
                out[4..6].copy_from_slice(&1u16.to_be_bytes());
                out[6] = self.source_prefix_len;
                out[7] = self.scope_prefix_len;
                let masked = mask_ipv4(v4, self.source_prefix_len);
                out[8..8 + byte_count].copy_from_slice(&masked.octets()[..byte_count]);
            }
            IpAddr::V6(v6) => {
                out[4..6].copy_from_slice(&2u16.to_be_bytes());
                out[6] = self.source_prefix_len;
                out[7] = self.scope_prefix_len;
                let masked = mask_ipv6(v6, self.source_prefix_len);
                out[8..8 + byte_count].copy_from_slice(&masked.octets()[..byte_count]);
            }
        }
        Ok(8 + byte_count)
    }

    /// Encodes this `ECS` option into wire bytes (`RFC 7871` §6), clearing unused trailing bits.
    ///
    /// # Errors
    ///
    /// Returns [`WireError::InvalidPrefixLen`] if `source_prefix_len` or `scope_prefix_len`
    /// exceeds the address family maximum.
    pub fn encode(&self) -> Result<Vec<u8>, WireError> {
        let mut buf = [0u8; 24];
        let total = self.encode_option_into_slice(&mut buf)?;
        Ok(buf[4..total].to_vec())
    }
}

fn validate_prefix_lens(
    address: IpAddr,
    source_prefix_len: u8,
    scope_prefix_len: u8,
) -> Result<(), WireError> {
    match address {
        IpAddr::V4(_) => {
            if source_prefix_len > 32 {
                return Err(WireError::InvalidPrefixLen {
                    family: "IPv4",
                    prefix_len: source_prefix_len,
                });
            }
            if scope_prefix_len > 32 {
                return Err(WireError::InvalidPrefixLen {
                    family: "IPv4",
                    prefix_len: scope_prefix_len,
                });
            }
        }
        IpAddr::V6(_) => {
            if source_prefix_len > 128 {
                return Err(WireError::InvalidPrefixLen {
                    family: "IPv6",
                    prefix_len: source_prefix_len,
                });
            }
            if scope_prefix_len > 128 {
                return Err(WireError::InvalidPrefixLen {
                    family: "IPv6",
                    prefix_len: scope_prefix_len,
                });
            }
        }
    }
    Ok(())
}

fn mask_ip(address: IpAddr, prefix_len: u8) -> IpAddr {
    match address {
        IpAddr::V4(v4) => IpAddr::V4(mask_ipv4(v4, prefix_len)),
        IpAddr::V6(v6) => IpAddr::V6(mask_ipv6(v6, prefix_len)),
    }
}

fn mask_ipv4(ip: Ipv4Addr, prefix_len: u8) -> Ipv4Addr {
    if prefix_len == 0 {
        return Ipv4Addr::UNSPECIFIED;
    }
    if prefix_len >= 32 {
        return ip;
    }
    let mask = !0u32 << (32 - u32::from(prefix_len));
    Ipv4Addr::from(u32::from(ip) & mask)
}

fn mask_ipv6(ip: Ipv6Addr, prefix_len: u8) -> Ipv6Addr {
    if prefix_len == 0 {
        return Ipv6Addr::UNSPECIFIED;
    }
    if prefix_len >= 128 {
        return ip;
    }
    let mask = !0u128 << (128 - u32::from(prefix_len));
    Ipv6Addr::from(u128::from(ip) & mask)
}
