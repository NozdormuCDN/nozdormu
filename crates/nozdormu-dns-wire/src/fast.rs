//! Zero-allocation authoritative query parser (`FastQuery`) and slice-direct wire response encoders.

use crate::edns::{ClientSubnet, DnsCookie, EDNS_OPT_COOKIE, EDNS_OPT_ECS};
use crate::error::WireError;
use crate::header::{DNS_HEADER_LEN, DnsHeader};
use crate::name::{
    CompressionTable, DnsName, MAX_LABEL_LEN, MAX_NAME_WIRE_LEN, decode_compressed_name,
};
use crate::question::DnsQuestion;
use crate::rdata::RData;
use crate::record::DnsRecord;
use crate::types::{Opcode, RCode, RecordClass, RecordType};

/// Stack-inline `EDNS0` metadata extracted by [`inspect_fast_query`] without heap allocation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FastEdns {
    /// Requestor `UDP` payload size (`OPT` `CLASS` field).
    pub udp_payload_size: u16,
    /// Upper 8 bits of extended `RCODE`.
    pub extended_rcode: u8,
    /// `EDNS` version byte (`0` for `EDNS0`).
    pub version: u8,
    /// `DNSSEC` OK (`DO`) flag (`0x8000`).
    pub do_bit: bool,
    /// First `EDNS0` Client Subnet (`ECS`) option, if present.
    pub ecs: Option<ClientSubnet>,
    /// First `EDNS0` `DNS` Cookie option, if present.
    pub cookie: Option<DnsCookie>,
}

/// Zero-allocation parsed view of a standard single-question authoritative `DNS` query
/// (`QR == 0`, `Opcode == Query`, `QDCOUNT == 1`, `ANCOUNT == 0`, `NSCOUNT == 0`, `ARCOUNT <= 1`).
#[derive(Debug, Clone)]
pub struct FastQuery<'a> {
    /// Decoded 12-byte query header.
    pub header: DnsHeader,
    /// Raw uncompressed Question section slice (`&packet[12..question_end]`), preserving `0x20` case.
    pub raw_question: &'a [u8],
    /// Raw uncompressed `QNAME` wire slice (`&packet[12..qname_end]`), preserving `0x20` case.
    pub raw_qname_wire: &'a [u8],
    /// Canonical ASCII-lowercased `QNAME` (inline `SmallVec<[u8; 64]>` for names `<= 64B`).
    pub canonical_qname: DnsName,
    /// Queried `RRTYPE`.
    pub qtype: RecordType,
    /// Queried `CLASS`.
    pub qclass: RecordClass,
    /// Optional stack-parsed `EDNS0` `OPT` metadata (`None` when `ARCOUNT == 0`).
    pub edns: Option<FastEdns>,
}

impl FastQuery<'_> {
    /// Returns `true` if `EDNS0` `OPT` is present with `DO = 1`.
    #[must_use]
    pub fn do_bit(&self) -> bool {
        self.edns.is_some_and(|e| e.do_bit)
    }

    /// Returns the clamped `UDP` response payload budget (`512..=1232`).
    #[must_use]
    pub fn clamped_udp_max_bytes(&self) -> usize {
        self.edns.map_or(512, |opt| {
            usize::from(opt.udp_payload_size.clamp(512, 1232))
        })
    }
}

/// Fast-path classification of an inbound `UDP` `DNS` packet prior to full `DnsMessage` decoding.
#[derive(Debug)]
pub enum FastPacketDisposition<'a> {
    /// Packet is shorter than the 12-byte `DNS` header (`UnexpectedEof`).
    MalformedHeader,
    /// Packet has `QR == 1` (inbound `DNS` response); must be silently ignored.
    InboundResponse,
    /// Standard single-question query parsed completely on the stack with `0` heap allocations.
    Fast(FastQuery<'a>),
    /// Packet uses non-fast-path header counts/opcode/additional records and requires `decode_message`.
    FallbackDecode,
    /// Standard query failed wire framing validation (`FormErr` eligible).
    MalformedQuery {
        /// Parsed 12-byte query header (`qr == false`).
        header: DnsHeader,
        /// Underlying wire decoding error.
        error: WireError,
    },
}

/// Inspects an inbound `UDP` packet in `O(QNAME)` time with `0` heap allocations for standard queries.
#[must_use]
pub fn inspect_fast_query(packet: &[u8]) -> FastPacketDisposition<'_> {
    if packet.len() < DNS_HEADER_LEN {
        return FastPacketDisposition::MalformedHeader;
    }
    // Check QR bit (MSB of byte 2) before doing any further work.
    if (packet[2] & 0x80) != 0 {
        return FastPacketDisposition::InboundResponse;
    }
    let Ok(mut header) = DnsHeader::decode(packet) else {
        return FastPacketDisposition::MalformedHeader;
    };

    if header.opcode != Opcode::Query
        || header.qd_count != 1
        || header.an_count != 0
        || header.ns_count != 0
        || header.ar_count > 1
    {
        return FastPacketDisposition::FallbackDecode;
    }

    match parse_fast_body(packet, &mut header) {
        Ok(Some(fast)) => FastPacketDisposition::Fast(fast),
        Ok(None) => FastPacketDisposition::FallbackDecode,
        Err(error) => FastPacketDisposition::MalformedQuery { header, error },
    }
}

fn parse_fast_body<'a>(
    packet: &'a [u8],
    header: &mut DnsHeader,
) -> Result<Option<FastQuery<'a>>, WireError> {
    let mut cursor = DNS_HEADER_LEN;
    let mut lower_buf = [0u8; MAX_NAME_WIRE_LEN];
    let mut wire_len = 0usize;

    loop {
        let len_byte = *packet.get(cursor).ok_or(WireError::UnexpectedEof)?;
        match len_byte & 0xC0 {
            0x00 => {
                let label_len = usize::from(len_byte);
                if label_len == 0 {
                    if wire_len + 1 > MAX_NAME_WIRE_LEN {
                        return Err(WireError::NameTooLong { len: wire_len + 1 });
                    }
                    lower_buf[wire_len] = 0;
                    wire_len += 1;
                    cursor += 1;
                    break;
                }
                if label_len > MAX_LABEL_LEN {
                    return Err(WireError::LabelTooLong { len: label_len });
                }
                let next_wire_len = wire_len + 1 + label_len + 1;
                if next_wire_len > MAX_NAME_WIRE_LEN {
                    return Err(WireError::NameTooLong { len: next_wire_len });
                }
                let start = cursor + 1;
                let end = start + label_len;
                let label = packet.get(start..end).ok_or(WireError::UnexpectedEof)?;
                lower_buf[wire_len] = len_byte;
                wire_len += 1;
                for &b in label {
                    lower_buf[wire_len] = b.to_ascii_lowercase();
                    wire_len += 1;
                }
                cursor = end;
            }
            0xC0 => {
                // Any compression pointer inside the first Question at offset 12 is invalid/looping;
                // delegate to `decode_compressed_name` to produce the exact canonical `WireError`.
                let _ = decode_compressed_name(packet, DNS_HEADER_LEN)?;
                return Ok(None);
            }
            _ => return Err(WireError::InvalidLabelType(len_byte)),
        }
    }

    let qname_end = cursor;
    let tail = packet
        .get(cursor..cursor + 4)
        .ok_or(WireError::UnexpectedEof)?;
    let qtype = RecordType::from_u16(u16::from_be_bytes([tail[0], tail[1]]));
    let qclass = RecordClass::from_u16(u16::from_be_bytes([tail[2], tail[3]]));
    cursor += 4;
    let question_end = cursor;

    let edns = if header.ar_count == 1 {
        let Some((fast_edns, next_cursor)) = parse_fast_opt_record(packet, cursor, header)? else {
            return Ok(None);
        };
        cursor = next_cursor;
        Some(fast_edns)
    } else {
        None
    };

    if cursor != packet.len() {
        return Err(WireError::TrailingBytes {
            remaining: packet.len() - cursor,
        });
    }

    Ok(Some(FastQuery {
        header: *header,
        raw_question: &packet[DNS_HEADER_LEN..question_end],
        raw_qname_wire: &packet[DNS_HEADER_LEN..qname_end],
        canonical_qname: DnsName::from_validated_wire_slice(&lower_buf[..wire_len]),
        qtype,
        qclass,
        edns,
    }))
}

fn parse_fast_opt_record(
    packet: &[u8],
    cursor: usize,
    header: &mut DnsHeader,
) -> Result<Option<(FastEdns, usize)>, WireError> {
    let Some(&owner_first) = packet.get(cursor) else {
        return Err(WireError::UnexpectedEof);
    };
    let after_owner = if owner_first == 0 {
        cursor + 1
    } else {
        let (owner_name, next_off) = decode_compressed_name(packet, cursor)?;
        let rtype_probe = packet
            .get(next_off..next_off + 2)
            .ok_or(WireError::UnexpectedEof)?;
        if RecordType::from_u16(u16::from_be_bytes([rtype_probe[0], rtype_probe[1]]))
            != RecordType::OPT
        {
            return Ok(None);
        }
        if !owner_name.is_root() {
            return Err(WireError::InvalidOptRecord(
                "OPT record owner name must be root '.'",
            ));
        }
        next_off
    };

    let fixed = packet
        .get(after_owner..after_owner + 10)
        .ok_or(WireError::UnexpectedEof)?;
    let rtype = RecordType::from_u16(u16::from_be_bytes([fixed[0], fixed[1]]));
    if rtype != RecordType::OPT {
        return Ok(None);
    }
    let udp_payload_size = u16::from_be_bytes([fixed[2], fixed[3]]);
    let extended_rcode = fixed[4];
    let version = fixed[5];
    let flags = u16::from_be_bytes([fixed[6], fixed[7]]);
    let do_bit = (flags & 0x8000) != 0;
    let rdlength = usize::from(u16::from_be_bytes([fixed[8], fixed[9]]));
    let rdata_start = after_owner + 10;
    let rdata_end = rdata_start
        .checked_add(rdlength)
        .ok_or(WireError::UnexpectedEof)?;
    let rdata = packet
        .get(rdata_start..rdata_end)
        .ok_or(WireError::UnexpectedEof)?;

    let mut ecs = None;
    let mut cookie = None;
    let mut opt_pos = 0usize;
    while opt_pos < rdata.len() {
        let opt_hdr = rdata
            .get(opt_pos..opt_pos + 4)
            .ok_or(WireError::UnexpectedEof)?;
        let code = u16::from_be_bytes([opt_hdr[0], opt_hdr[1]]);
        let opt_len = usize::from(u16::from_be_bytes([opt_hdr[2], opt_hdr[3]]));
        opt_pos += 4;
        let opt_data = rdata
            .get(opt_pos..opt_pos + opt_len)
            .ok_or(WireError::UnexpectedEof)?;
        opt_pos += opt_len;

        match code {
            EDNS_OPT_ECS => {
                let parsed = ClientSubnet::decode(opt_data)?;
                if ecs.is_none() {
                    ecs = Some(parsed);
                }
            }
            EDNS_OPT_COOKIE => {
                let parsed = DnsCookie::decode(opt_data)?;
                if cookie.is_none() {
                    cookie = Some(parsed);
                }
            }
            _ => {}
        }
    }

    let rcode_low = header.rcode.to_u16() & 0x000F;
    header.rcode = RCode::from_u16((u16::from(extended_rcode) << 4) | rcode_low);

    Ok(Some((
        FastEdns {
            udp_payload_size,
            extended_rcode,
            version,
            do_bit,
            ecs,
            cookie,
        },
        rdata_end,
    )))
}

/// Encodes a 12-byte `FormErr` response directly into `out` (`0` allocations).
#[must_use]
pub fn encode_formerr_into_slice(req_hdr: DnsHeader, out: &mut [u8]) -> Option<usize> {
    if out.len() < DNS_HEADER_LEN {
        return None;
    }
    let resp_hdr = DnsHeader {
        id: req_hdr.id,
        qr: true,
        opcode: req_hdr.opcode,
        aa: false,
        tc: false,
        rd: req_hdr.rd,
        ra: false,
        z: false,
        ad: false,
        cd: req_hdr.cd,
        rcode: RCode::FormErr,
        qd_count: 0,
        an_count: 0,
        ns_count: 0,
        ar_count: 0,
    };
    out[..DNS_HEADER_LEN].copy_from_slice(&resp_hdr.to_bytes());
    Some(DNS_HEADER_LEN)
}

/// Encodes a `TC=1` `RRL` Slip response directly into `out` (`0` allocations).
///
/// When `reply_cookie` is `None`, `ARCOUNT` is `0` (matching standard `TC=1` Slip packets).
/// When `reply_cookie` is `Some`, an `EDNS0` `OPT` record echoing the Server Cookie is attached if
/// it fits within `max_bytes`.
#[must_use]
pub fn encode_slip_fast_response(
    query: &FastQuery<'_>,
    aa: bool,
    reply_cookie: Option<DnsCookie>,
    server_edns_udp_size: u16,
    max_bytes: usize,
    out: &mut [u8],
) -> Option<usize> {
    let q_len = query.raw_question.len();
    let base_len = DNS_HEADER_LEN + q_len;
    let limit = max_bytes.min(out.len());
    if base_len > limit {
        return None;
    }

    let mut opt_buf = [0u8; 80];
    let opt_len = if let (Some(req_edns), Some(cookie)) = (query.edns, reply_cookie) {
        let len = write_fast_opt_record(
            server_edns_udp_size,
            0,
            req_edns.do_bit,
            None,
            Some(cookie),
            &mut opt_buf,
        )?;
        if base_len + len <= limit { len } else { 0 }
    } else {
        0
    };

    let hdr = DnsHeader {
        id: query.header.id,
        qr: true,
        opcode: query.header.opcode,
        aa,
        tc: true,
        rd: query.header.rd,
        ra: false,
        z: false,
        ad: false,
        cd: query.header.cd,
        rcode: RCode::NoError,
        qd_count: 1,
        an_count: 0,
        ns_count: 0,
        ar_count: u16::from(opt_len > 0),
    };
    out[..DNS_HEADER_LEN].copy_from_slice(&hdr.to_bytes());
    out[DNS_HEADER_LEN..base_len].copy_from_slice(query.raw_question);
    if opt_len > 0 {
        out[base_len..base_len + opt_len].copy_from_slice(&opt_buf[..opt_len]);
    }
    Some(base_len + opt_len)
}

/// Encodes an empty-body status response (`Refused`, `BadVers`, `BadCookie`, `ServFail`)
/// preserving the Question section and optional `EDNS0` `OPT` directly into `out` (`0` allocations).
#[must_use]
#[allow(clippy::too_many_arguments)]
pub fn encode_simple_fast_response(
    query: &FastQuery<'_>,
    rcode: RCode,
    aa: bool,
    server_edns_udp_size: u16,
    reply_ecs: Option<ClientSubnet>,
    reply_cookie: Option<DnsCookie>,
    max_bytes: usize,
    out: &mut [u8],
) -> Option<usize> {
    let q_len = query.raw_question.len();
    let base_len = DNS_HEADER_LEN + q_len;
    let limit = max_bytes.min(out.len());
    if base_len > limit {
        return None;
    }

    let rcode_u16 = rcode.to_u16();
    let ext_rcode = u8::try_from(rcode_u16 >> 4).unwrap_or(0);

    let mut opt_buf = [0u8; 80];
    let opt_len = if let Some(req_edns) = query.edns {
        let len = write_fast_opt_record(
            server_edns_udp_size,
            ext_rcode,
            req_edns.do_bit,
            reply_ecs,
            reply_cookie,
            &mut opt_buf,
        )?;
        if base_len + len <= limit {
            len
        } else {
            return None;
        }
    } else if ext_rcode != 0 {
        // Extended RCODE (> 15, such as BadVers or BadCookie) requires an OPT record.
        let len = write_fast_opt_record(
            server_edns_udp_size,
            ext_rcode,
            false,
            None,
            reply_cookie,
            &mut opt_buf,
        )?;
        if base_len + len <= limit {
            len
        } else {
            return None;
        }
    } else {
        0
    };

    let hdr = DnsHeader {
        id: query.header.id,
        qr: true,
        opcode: query.header.opcode,
        aa,
        tc: false,
        rd: query.header.rd,
        ra: false,
        z: false,
        ad: false,
        cd: query.header.cd,
        rcode,
        qd_count: 1,
        an_count: 0,
        ns_count: 0,
        ar_count: u16::from(opt_len > 0),
    };
    out[..DNS_HEADER_LEN].copy_from_slice(&hdr.to_bytes());
    out[DNS_HEADER_LEN..base_len].copy_from_slice(query.raw_question);
    if opt_len > 0 {
        out[base_len..base_len + opt_len].copy_from_slice(&opt_buf[..opt_len]);
    }
    Some(base_len + opt_len)
}

/// Assembles a complete authoritative `NoError` response from a precompiled `0xC00C` answer block
/// directly into `out` (`0` heap allocations).
///
/// Returns `None` if the assembled packet exceeds `max_bytes` (allowing the caller to fall back
/// to `RFC 2181` truncation).
#[must_use]
#[allow(clippy::too_many_arguments)]
pub fn encode_precompiled_fast_response(
    query: &FastQuery<'_>,
    preencoded_answers: &[u8],
    an_count: u16,
    server_edns_udp_size: u16,
    reply_ecs: Option<ClientSubnet>,
    reply_cookie: Option<DnsCookie>,
    max_bytes: usize,
    out: &mut [u8],
) -> Option<usize> {
    let q_len = query.raw_question.len();
    let ans_len = preencoded_answers.len();
    let mut opt_buf = [0u8; 80];
    let opt_len = if let Some(req_edns) = query.edns {
        write_fast_opt_record(
            server_edns_udp_size,
            0,
            req_edns.do_bit,
            reply_ecs,
            reply_cookie,
            &mut opt_buf,
        )?
    } else {
        0
    };

    let total_len = DNS_HEADER_LEN + q_len + ans_len + opt_len;
    if total_len > max_bytes || total_len > out.len() {
        return None;
    }

    let hdr = DnsHeader {
        id: query.header.id,
        qr: true,
        opcode: Opcode::Query,
        aa: true,
        tc: false,
        rd: query.header.rd,
        ra: false,
        z: false,
        ad: false,
        cd: query.header.cd,
        rcode: RCode::NoError,
        qd_count: 1,
        an_count,
        ns_count: 0,
        ar_count: u16::from(opt_len > 0),
    };
    out[..DNS_HEADER_LEN].copy_from_slice(&hdr.to_bytes());
    let ans_start = DNS_HEADER_LEN + q_len;
    out[DNS_HEADER_LEN..ans_start].copy_from_slice(query.raw_question);
    let opt_start = ans_start + ans_len;
    out[ans_start..opt_start].copy_from_slice(preencoded_answers);
    if opt_len > 0 {
        out[opt_start..total_len].copy_from_slice(&opt_buf[..opt_len]);
    }
    Some(total_len)
}

fn write_fast_opt_record(
    udp_payload_size: u16,
    extended_rcode: u8,
    do_bit: bool,
    reply_ecs: Option<ClientSubnet>,
    reply_cookie: Option<DnsCookie>,
    out: &mut [u8; 80],
) -> Option<usize> {
    out[0] = 0; // root '.'
    out[1..3].copy_from_slice(&RecordType::OPT.to_u16().to_be_bytes());
    out[3..5].copy_from_slice(&udp_payload_size.to_be_bytes());
    out[5] = extended_rcode;
    out[6] = 0; // EDNS version 0
    let flags: u16 = if do_bit { 0x8000 } else { 0 };
    out[7..9].copy_from_slice(&flags.to_be_bytes());

    let mut pos = 11usize;
    if let Some(ecs) = reply_ecs {
        let mut ecs_buf = [0u8; 24];
        let n = ecs.encode_option_into_slice(&mut ecs_buf).ok()?;
        out[pos..pos + n].copy_from_slice(&ecs_buf[..n]);
        pos += n;
    }
    if let Some(cookie) = reply_cookie {
        let mut cookie_buf = [0u8; 44];
        let n = cookie.encode_option_into_slice(&mut cookie_buf);
        out[pos..pos + n].copy_from_slice(&cookie_buf[..n]);
        pos += n;
    }
    let rdlen = u16::try_from(pos - 11).ok()?;
    out[9..11].copy_from_slice(&rdlen.to_be_bytes());
    Some(pos)
}

/// Precompiles a static `RRset` into wire Answer-section bytes anchored to Question `QNAME` offset
/// `0xC00C` (`12`).
///
/// - For exact owners (`!is_wildcard`), simulates encoding immediately after a `12B` header +
///   `(owner, rtype, IN)` Question so both the `0xC00C` owner pointer and any `RFC 1035` internal
///   `RDATA` compression pointers (`NS`, `MX`, `SOA`) have exact byte offsets.
/// - For wildcard owners (`is_wildcard`), runtime `QNAME` wire length varies per query, so only
///   `RRTYPE`s whose `RDATA` contains no compressed domain names (`A`, `AAAA`, `TXT`, `SRV`,
///   `HTTPS`, `SVCB`, `CAA`, `DS`, `DNSKEY`) are precompiled with `0xC00C`; compressible `RDATA`
///   types return `Ok(None)` to use runtime compression.
///
/// # Errors
///
/// Returns [`WireError`] if any record in `records` fails wire validation.
pub fn precompile_static_rrset_wire(
    owner: &DnsName,
    is_wildcard: bool,
    rtype: RecordType,
    records: &[DnsRecord],
) -> Result<Option<Vec<u8>>, WireError> {
    if records.is_empty() || u16::try_from(records.len()).is_err() {
        return Ok(None);
    }

    if is_wildcard {
        if records.iter().any(|r| rdata_uses_compression(&r.rdata)) {
            return Ok(None);
        }
        let mut out = Vec::with_capacity(records.len() * 32);
        for rr in records {
            out.extend_from_slice(&0xC00Cu16.to_be_bytes());
            out.extend_from_slice(&rr.rtype.to_u16().to_be_bytes());
            out.extend_from_slice(&rr.rclass.to_u16().to_be_bytes());
            out.extend_from_slice(&rr.ttl.to_be_bytes());
            let rdlen_pos = out.len();
            out.extend_from_slice(&0u16.to_be_bytes());
            let rdata_start = out.len();
            rr.rdata.encode_wire_into(&mut out, None, false)?;
            let rdlen =
                u16::try_from(out.len() - rdata_start).map_err(|_| WireError::InvalidRData {
                    rtype: rr.rtype,
                    reason: "precompiled RDLENGTH exceeds 65535".to_owned(),
                })?;
            let [b0, b1] = rdlen.to_be_bytes();
            out[rdlen_pos] = b0;
            out[rdlen_pos + 1] = b1;
        }
        return Ok(Some(out));
    }

    let mut scratch = Vec::with_capacity(64 + records.len() * 32);
    scratch.extend_from_slice(&[0u8; DNS_HEADER_LEN]);
    let mut comp = CompressionTable::default();
    let dummy_q = DnsQuestion::new(owner.clone(), rtype);
    dummy_q.encode_into(&mut scratch, &mut comp);
    let question_end = scratch.len();

    for rr in records {
        rr.encode_into(&mut scratch, &mut comp)?;
    }

    Ok(Some(scratch[question_end..].to_vec()))
}

const fn rdata_uses_compression(rdata: &RData) -> bool {
    matches!(
        rdata,
        RData::NS(_) | RData::CNAME(_) | RData::PTR(_) | RData::MX { .. } | RData::SOA { .. }
    )
}
