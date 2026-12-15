//! DNS 12-byte message header (`RFC 1035` §4.1.1 / `RFC 4035` `AD`/`CD` bits).

use crate::error::WireError;
use crate::types::{Opcode, RCode};

/// Fixed byte length of a DNS message header (`12` octets).
pub const DNS_HEADER_LEN: usize = 12;

/// Decoded 12-byte DNS message header (`RFC 1035` §4.1.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[allow(clippy::struct_excessive_bools)]
pub struct DnsHeader {
    /// Query/response correlation identifier.
    pub id: u16,
    /// `false` for query, `true` for response.
    pub qr: bool,
    /// Operation code.
    pub opcode: Opcode,
    /// Authoritative Answer flag.
    pub aa: bool,
    /// Truncated flag (`TC = 1`).
    pub tc: bool,
    /// Recursion Desired flag.
    pub rd: bool,
    /// Recursion Available flag.
    pub ra: bool,
    /// Reserved `Z` bit (must be zero in standard messages).
    pub z: bool,
    /// Authentic Data (`AD`) flag (`RFC 4035`).
    pub ad: bool,
    /// Checking Disabled (`CD`) flag (`RFC 4035`).
    pub cd: bool,
    /// Response code (12-bit when combined with `EDNS0` `extended_rcode`).
    pub rcode: RCode,
    /// Number of entries in the Question section.
    pub qd_count: u16,
    /// Number of resource records in the Answer section.
    pub an_count: u16,
    /// Number of resource records in the Authority section.
    pub ns_count: u16,
    /// Number of resource records in the Additional section.
    pub ar_count: u16,
}

impl DnsHeader {
    /// Decodes a 12-byte DNS header from `bytes`.
    ///
    /// # Errors
    ///
    /// Returns [`WireError::UnexpectedEof`] if `bytes.len() < 12`.
    pub fn decode(bytes: &[u8]) -> Result<Self, WireError> {
        if bytes.len() < DNS_HEADER_LEN {
            return Err(WireError::UnexpectedEof);
        }
        let id = u16::from_be_bytes([bytes[0], bytes[1]]);
        let flags = u16::from_be_bytes([bytes[2], bytes[3]]);
        let qd_count = u16::from_be_bytes([bytes[4], bytes[5]]);
        let answer_count = u16::from_be_bytes([bytes[6], bytes[7]]);
        let ns_count = u16::from_be_bytes([bytes[8], bytes[9]]);
        let additional_count = u16::from_be_bytes([bytes[10], bytes[11]]);

        let opcode_val = u8::try_from((flags >> 11) & 0x0F).unwrap_or(0);
        let rcode_low = flags & 0x000F;

        Ok(Self {
            id,
            qr: (flags & 0x8000) != 0,
            opcode: Opcode::from_u8(opcode_val),
            aa: (flags & 0x0400) != 0,
            tc: (flags & 0x0200) != 0,
            rd: (flags & 0x0100) != 0,
            ra: (flags & 0x0080) != 0,
            z: (flags & 0x0040) != 0,
            ad: (flags & 0x0020) != 0,
            cd: (flags & 0x0010) != 0,
            rcode: RCode::from_u16(rcode_low),
            qd_count,
            an_count: answer_count,
            ns_count,
            ar_count: additional_count,
        })
    }

    /// Encodes this header directly into a 12-byte stack array (`0` allocations).
    #[must_use]
    pub const fn to_bytes(&self) -> [u8; DNS_HEADER_LEN] {
        let mut flags: u16 = 0;
        if self.qr {
            flags |= 0x8000;
        }
        flags |= (self.opcode.to_u8() as u16 & 0x0F) << 11;
        if self.aa {
            flags |= 0x0400;
        }
        if self.tc {
            flags |= 0x0200;
        }
        if self.rd {
            flags |= 0x0100;
        }
        if self.ra {
            flags |= 0x0080;
        }
        if self.z {
            flags |= 0x0040;
        }
        if self.ad {
            flags |= 0x0020;
        }
        if self.cd {
            flags |= 0x0010;
        }
        flags |= self.rcode.to_u16() & 0x000F;

        let [id0, id1] = self.id.to_be_bytes();
        let [fl0, fl1] = flags.to_be_bytes();
        let [qd0, qd1] = self.qd_count.to_be_bytes();
        let [an0, an1] = self.an_count.to_be_bytes();
        let [ns0, ns1] = self.ns_count.to_be_bytes();
        let [ar0, ar1] = self.ar_count.to_be_bytes();
        [id0, id1, fl0, fl1, qd0, qd1, an0, an1, ns0, ns1, ar0, ar1]
    }

    /// Encodes this header into `out` (appending `12` bytes).
    pub fn encode_into(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.to_bytes());
    }
}
