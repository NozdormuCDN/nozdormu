//! DNS Resource Record (`RR`) representation and wire codec (`RFC 1035` §4.1.3).

use crate::error::WireError;
use crate::name::{CompressionTable, DnsName, decode_compressed_name};
use crate::rdata::RData;
use crate::types::{RecordClass, RecordType};

/// Decoded resource record header metadata used prior to `RDATA` parsing.
pub(crate) struct RawRecordHeader {
    pub(crate) name: DnsName,
    pub(crate) rtype: RecordType,
    pub(crate) raw_class: u16,
    pub(crate) ttl: u32,
    pub(crate) rdlength: usize,
    pub(crate) rdata_start: usize,
    pub(crate) next_offset: usize,
}

/// A single DNS Resource Record (`RR`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsRecord {
    /// Owner domain name.
    pub name: DnsName,
    /// Record type (`RRTYPE`).
    pub rtype: RecordType,
    /// Record class (`CLASS`).
    pub rclass: RecordClass,
    /// Time to live in seconds (`TTL`).
    pub ttl: u32,
    /// Typed resource record payload.
    pub rdata: RData,
}

impl DnsRecord {
    /// Creates an `IN`-class [`DnsRecord`], deriving `rtype` from `rdata`.
    #[must_use]
    pub const fn new(name: DnsName, ttl: u32, rdata: RData) -> Self {
        let rtype = rdata.record_type();
        Self {
            name,
            rtype,
            rclass: RecordClass::IN,
            ttl,
            rdata,
        }
    }

    /// Creates a [`DnsRecord`] with an explicit [`RecordClass`].
    #[must_use]
    pub const fn with_class(name: DnsName, rclass: RecordClass, ttl: u32, rdata: RData) -> Self {
        let rtype = rdata.record_type();
        Self {
            name,
            rtype,
            rclass,
            ttl,
            rdata,
        }
    }

    /// Decodes a raw RR header before `RDATA` parsing.
    pub(crate) fn decode_raw_header(
        packet: &[u8],
        offset: usize,
    ) -> Result<RawRecordHeader, WireError> {
        let (name, cursor) = decode_compressed_name(packet, offset)?;
        let fixed = packet
            .get(cursor..cursor + 10)
            .ok_or(WireError::UnexpectedEof)?;
        let rtype = RecordType::from_u16(u16::from_be_bytes([fixed[0], fixed[1]]));
        let raw_class = u16::from_be_bytes([fixed[2], fixed[3]]);
        let ttl = u32::from_be_bytes([fixed[4], fixed[5], fixed[6], fixed[7]]);
        let rdlength = usize::from(u16::from_be_bytes([fixed[8], fixed[9]]));
        let rdata_start = cursor + 10;
        let next_offset = rdata_start
            .checked_add(rdlength)
            .ok_or(WireError::UnexpectedEof)?;
        if next_offset > packet.len() {
            return Err(WireError::UnexpectedEof);
        }
        Ok(RawRecordHeader {
            name,
            rtype,
            raw_class,
            ttl,
            rdlength,
            rdata_start,
            next_offset,
        })
    }

    /// Encodes this [`DnsRecord`] into `out` using `comp` for compression.
    ///
    /// # Errors
    ///
    /// Returns [`WireError`] if `RDATA` encoding fails or `RDLENGTH` exceeds `65535` bytes.
    pub(crate) fn encode_into(
        &self,
        out: &mut Vec<u8>,
        comp: &mut CompressionTable,
    ) -> Result<(), WireError> {
        comp.write_compressed(&self.name, out);
        out.extend_from_slice(&self.rtype.to_u16().to_be_bytes());
        out.extend_from_slice(&self.rclass.to_u16().to_be_bytes());
        out.extend_from_slice(&self.ttl.to_be_bytes());

        let rdlen_pos = out.len();
        out.extend_from_slice(&0u16.to_be_bytes());
        let rdata_start = out.len();
        self.rdata.encode_wire_into(out, Some(comp), false)?;
        let rdata_len = out.len() - rdata_start;
        let rdlen = u16::try_from(rdata_len).map_err(|_| WireError::InvalidRData {
            rtype: self.rtype,
            reason: format!("RDLENGTH {rdata_len} exceeds 65535"),
        })?;
        let [b0, b1] = rdlen.to_be_bytes();
        out[rdlen_pos] = b0;
        out[rdlen_pos + 1] = b1;
        Ok(())
    }
}
