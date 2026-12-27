//! DNS Question section entry (`RFC 1035` §4.1.2).

use crate::error::WireError;
use crate::name::{CompressionTable, DnsName, decode_compressed_name};
use crate::types::{RecordClass, RecordType};

/// A single entry in the DNS Question section.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct DnsQuestion {
    /// Queried domain name.
    pub name: DnsName,
    /// Queried resource record type (`QTYPE`).
    pub qtype: RecordType,
    /// Queried resource record class (`QCLASS`).
    pub qclass: RecordClass,
}

impl DnsQuestion {
    /// Creates an `IN`-class [`DnsQuestion`].
    #[must_use]
    pub const fn new(name: DnsName, qtype: RecordType) -> Self {
        Self {
            name,
            qtype,
            qclass: RecordClass::IN,
        }
    }

    /// Decodes a [`DnsQuestion`] starting at `offset` within `packet`.
    ///
    /// # Errors
    ///
    /// Returns [`WireError`] if the name or trailing 4-byte `QTYPE`/`QCLASS` fields are truncated
    /// or malformed.
    pub(crate) fn decode(packet: &[u8], offset: usize) -> Result<(Self, usize), WireError> {
        let (name, cursor) = decode_compressed_name(packet, offset)?;
        let tail = packet
            .get(cursor..cursor + 4)
            .ok_or(WireError::UnexpectedEof)?;
        let qtype = RecordType::from_u16(u16::from_be_bytes([tail[0], tail[1]]));
        let qclass = RecordClass::from_u16(u16::from_be_bytes([tail[2], tail[3]]));
        Ok((
            Self {
                name,
                qtype,
                qclass,
            },
            cursor + 4,
        ))
    }

    /// Encodes this question into `out` using the provided [`CompressionTable`].
    pub(crate) fn encode_into(&self, out: &mut Vec<u8>, comp: &mut CompressionTable) {
        comp.write_compressed(&self.name, out);
        out.extend_from_slice(&self.qtype.to_u16().to_be_bytes());
        out.extend_from_slice(&self.qclass.to_u16().to_be_bytes());
    }
}
