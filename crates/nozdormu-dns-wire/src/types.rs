//! Core DNS protocol enumerations (`Opcode`, `RCode`, `RecordClass`, `RecordType`).

use std::fmt;
use std::str::FromStr;

use crate::error::WireError;

/// DNS message operation code (`RFC 1035` §4.1.1 / `RFC 6895`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Default)]
pub enum Opcode {
    /// Standard query (`0`).
    #[default]
    Query,
    /// Inverse query (`1`, obsolete).
    IQuery,
    /// Server status request (`2`).
    Status,
    /// Zone change notification (`4`, `RFC 1996`).
    Notify,
    /// Dynamic DNS update (`5`, `RFC 2136`).
    Update,
    /// Unassigned or extended 4-bit opcode (`0..=15`).
    Other(u8),
}

impl Opcode {
    /// Converts a 4-bit wire value to an [`Opcode`].
    #[must_use]
    pub const fn from_u8(val: u8) -> Self {
        match val & 0x0F {
            0 => Self::Query,
            1 => Self::IQuery,
            2 => Self::Status,
            4 => Self::Notify,
            5 => Self::Update,
            other => Self::Other(other),
        }
    }

    /// Returns the 4-bit wire value of this [`Opcode`].
    #[must_use]
    pub const fn to_u8(self) -> u8 {
        match self {
            Self::Query => 0,
            Self::IQuery => 1,
            Self::Status => 2,
            Self::Notify => 4,
            Self::Update => 5,
            Self::Other(val) => val & 0x0F,
        }
    }
}

/// DNS response code (`RFC 1035` §4.1.1 / `RFC 6891` extended 12-bit `RCODE`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Default)]
pub enum RCode {
    /// No error condition (`0`).
    #[default]
    NoError,
    /// Format error: server unable to interpret query (`1`).
    FormErr,
    /// Server failure (`2`).
    ServFail,
    /// Non-existent domain (`3`).
    NxDomain,
    /// Not implemented (`4`).
    NotImp,
    /// Query refused (`5`).
    Refused,
    /// Bad `EDNS` version (`16`, `RFC 6891`).
    BadVers,
    /// Bad or missing `DNS` Server Cookie (`23`, `RFC 7873` / `RFC 9018`).
    BadCookie,
    /// Any other 12-bit response code.
    Other(u16),
}

impl RCode {
    /// Converts a 12-bit response code to an [`RCode`].
    #[must_use]
    pub const fn from_u16(val: u16) -> Self {
        match val {
            0 => Self::NoError,
            1 => Self::FormErr,
            2 => Self::ServFail,
            3 => Self::NxDomain,
            4 => Self::NotImp,
            5 => Self::Refused,
            16 => Self::BadVers,
            23 => Self::BadCookie,
            other => Self::Other(other),
        }
    }

    /// Returns the 12-bit integer value of this [`RCode`].
    #[must_use]
    pub const fn to_u16(self) -> u16 {
        match self {
            Self::NoError => 0,
            Self::FormErr => 1,
            Self::ServFail => 2,
            Self::NxDomain => 3,
            Self::NotImp => 4,
            Self::Refused => 5,
            Self::BadVers => 16,
            Self::BadCookie => 23,
            Self::Other(val) => val & 0x0FFF,
        }
    }
}

/// DNS resource record class (`RFC 1035` §3.2.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Default)]
#[allow(clippy::upper_case_acronyms)]
pub enum RecordClass {
    /// Internet (`1`).
    #[default]
    IN,
    /// CSNET (`2`, obsolete).
    CS,
    /// Chaos (`3`).
    CH,
    /// Hesiod (`4`).
    HS,
    /// `NONE` (`254`, `RFC 2136`).
    NONE,
    /// `ANY` / `*` wildcard class (`255`).
    ANY,
    /// Any other 16-bit class value.
    Other(u16),
}

impl RecordClass {
    /// Converts a 16-bit wire value to a [`RecordClass`].
    #[must_use]
    pub const fn from_u16(val: u16) -> Self {
        match val {
            1 => Self::IN,
            2 => Self::CS,
            3 => Self::CH,
            4 => Self::HS,
            254 => Self::NONE,
            255 => Self::ANY,
            other => Self::Other(other),
        }
    }

    /// Returns the 16-bit wire value of this [`RecordClass`].
    #[must_use]
    pub const fn to_u16(self) -> u16 {
        match self {
            Self::IN => 1,
            Self::CS => 2,
            Self::CH => 3,
            Self::HS => 4,
            Self::NONE => 254,
            Self::ANY => 255,
            Self::Other(val) => val,
        }
    }
}

/// DNS resource record type (`RRTYPE`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[allow(clippy::upper_case_acronyms)]
pub enum RecordType {
    /// `IPv4` host address (`1`).
    A,
    /// Authoritative name server (`2`).
    NS,
    /// Canonical name for an alias (`5`).
    CNAME,
    /// Start of a zone of authority (`6`).
    SOA,
    /// Domain name pointer (`12`).
    PTR,
    /// Mail exchange (`15`).
    MX,
    /// Text strings (`16`).
    TXT,
    /// `IPv6` host address (`28`).
    AAAA,
    /// Service locator (`33`, `RFC 2782`).
    SRV,
    /// `EDNS0` option pseudo-record (`41`, `RFC 6891`).
    OPT,
    /// Delegation signer (`43`, `RFC 4034`).
    DS,
    /// DNSSEC signature (`46`, `RFC 4034`).
    RRSIG,
    /// Next secure record (`47`, `RFC 4034`).
    NSEC,
    /// DNSSEC public key (`48`, `RFC 4034`).
    DNSKEY,
    /// Service binding (`64`, `RFC 9460`).
    SVCB,
    /// `HTTPS` service binding (`65`, `RFC 9460`).
    HTTPS,
    /// `ANY` / `*` query type (`255`).
    ANY,
    /// Certification Authority Authorization (`257`, `RFC 8659`).
    CAA,
    /// Any other 16-bit `RRTYPE`.
    Other(u16),
}

impl RecordType {
    /// Converts a 16-bit wire value to a [`RecordType`].
    #[must_use]
    pub const fn from_u16(val: u16) -> Self {
        match val {
            1 => Self::A,
            2 => Self::NS,
            5 => Self::CNAME,
            6 => Self::SOA,
            12 => Self::PTR,
            15 => Self::MX,
            16 => Self::TXT,
            28 => Self::AAAA,
            33 => Self::SRV,
            41 => Self::OPT,
            43 => Self::DS,
            46 => Self::RRSIG,
            47 => Self::NSEC,
            48 => Self::DNSKEY,
            64 => Self::SVCB,
            65 => Self::HTTPS,
            255 => Self::ANY,
            257 => Self::CAA,
            other => Self::Other(other),
        }
    }

    /// Returns the 16-bit wire value of this [`RecordType`].
    #[must_use]
    pub const fn to_u16(self) -> u16 {
        match self {
            Self::A => 1,
            Self::NS => 2,
            Self::CNAME => 5,
            Self::SOA => 6,
            Self::PTR => 12,
            Self::MX => 15,
            Self::TXT => 16,
            Self::AAAA => 28,
            Self::SRV => 33,
            Self::OPT => 41,
            Self::DS => 43,
            Self::RRSIG => 46,
            Self::NSEC => 47,
            Self::DNSKEY => 48,
            Self::SVCB => 64,
            Self::HTTPS => 65,
            Self::ANY => 255,
            Self::CAA => 257,
            Self::Other(val) => val,
        }
    }
}

impl fmt::Display for RecordType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::A => f.write_str("A"),
            Self::NS => f.write_str("NS"),
            Self::CNAME => f.write_str("CNAME"),
            Self::SOA => f.write_str("SOA"),
            Self::PTR => f.write_str("PTR"),
            Self::MX => f.write_str("MX"),
            Self::TXT => f.write_str("TXT"),
            Self::AAAA => f.write_str("AAAA"),
            Self::SRV => f.write_str("SRV"),
            Self::OPT => f.write_str("OPT"),
            Self::DS => f.write_str("DS"),
            Self::RRSIG => f.write_str("RRSIG"),
            Self::NSEC => f.write_str("NSEC"),
            Self::DNSKEY => f.write_str("DNSKEY"),
            Self::SVCB => f.write_str("SVCB"),
            Self::HTTPS => f.write_str("HTTPS"),
            Self::ANY => f.write_str("ANY"),
            Self::CAA => f.write_str("CAA"),
            Self::Other(code) => write!(f, "TYPE{code}"),
        }
    }
}

impl FromStr for RecordType {
    type Err = WireError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let upper = s.trim().to_ascii_uppercase();
        match upper.as_str() {
            "A" => Ok(Self::A),
            "NS" => Ok(Self::NS),
            "CNAME" => Ok(Self::CNAME),
            "SOA" => Ok(Self::SOA),
            "PTR" => Ok(Self::PTR),
            "MX" => Ok(Self::MX),
            "TXT" => Ok(Self::TXT),
            "AAAA" => Ok(Self::AAAA),
            "SRV" => Ok(Self::SRV),
            "OPT" => Ok(Self::OPT),
            "DS" => Ok(Self::DS),
            "RRSIG" => Ok(Self::RRSIG),
            "NSEC" => Ok(Self::NSEC),
            "DNSKEY" => Ok(Self::DNSKEY),
            "SVCB" => Ok(Self::SVCB),
            "HTTPS" => Ok(Self::HTTPS),
            "ANY" | "*" => Ok(Self::ANY),
            "CAA" => Ok(Self::CAA),
            other => {
                if let Some(num) = other.strip_prefix("TYPE")
                    && let Ok(code) = num.parse::<u16>()
                {
                    return Ok(Self::from_u16(code));
                }
                Err(WireError::InvalidRData {
                    rtype: Self::Other(0),
                    reason: format!("unknown record type: {s}"),
                })
            }
        }
    }
}
