//! Complete DNS message codec (`encode_message`, `decode_message`, and `TCP` 2-byte framing).

use crate::edns::{ClientSubnet, Edns0Opt};
use crate::error::WireError;
use crate::header::{DNS_HEADER_LEN, DnsHeader};
use crate::name::CompressionTable;
use crate::question::DnsQuestion;
use crate::rdata::RData;
use crate::record::DnsRecord;
use crate::types::{RCode, RecordClass, RecordType};

/// Maximum payload length of a single 2-byte length-prefixed `TCP` DNS frame (`65535` bytes).
pub const MAX_TCP_FRAME_LEN: usize = u16::MAX as usize;

/// Complete decoded or constructed DNS message.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct DnsMessage {
    /// 12-byte DNS message header.
    pub header: DnsHeader,
    /// Question section entries.
    pub questions: Vec<DnsQuestion>,
    /// Answer section resource records.
    pub answers: Vec<DnsRecord>,
    /// Authority section resource records.
    pub authorities: Vec<DnsRecord>,
    /// Additional section resource records (excluding `EDNS0` `OPT`, which lives in [`Self::edns`]).
    pub additionals: Vec<DnsRecord>,
    /// Optional `EDNS0` `OPT` pseudo-record (`RFC 6891`).
    pub edns: Option<Edns0Opt>,
}

impl DnsMessage {
    /// Creates a standard recursive query message (`RD = true`).
    #[must_use]
    pub fn new_query(id: u16, question: DnsQuestion) -> Self {
        Self {
            header: DnsHeader {
                id,
                rd: true,
                qd_count: 1,
                ..DnsHeader::default()
            },
            questions: vec![question],
            ..Self::default()
        }
    }

    /// Creates a response skeleton copying `id`, `opcode`, `rd`, and `questions` from `query`.
    #[must_use]
    pub fn new_response(query: &Self, rcode: RCode) -> Self {
        Self {
            header: DnsHeader {
                id: query.header.id,
                qr: true,
                opcode: query.header.opcode,
                aa: false,
                tc: false,
                rd: query.header.rd,
                ra: false,
                z: false,
                ad: false,
                cd: query.header.cd,
                rcode,
                qd_count: u16::try_from(query.questions.len()).unwrap_or(u16::MAX),
                an_count: 0,
                ns_count: 0,
                ar_count: 0,
            },
            questions: query.questions.clone(),
            answers: Vec::new(),
            authorities: Vec::new(),
            additionals: Vec::new(),
            edns: None,
        }
    }

    /// Returns `true` if `EDNS0` `OPT` is present with the DNSSEC OK (`DO`) bit set.
    #[must_use]
    pub fn do_bit(&self) -> bool {
        self.edns.as_ref().is_some_and(|opt| opt.do_bit)
    }

    /// Returns the first `EDNS0` Client Subnet (`ECS`) option from [`Self::edns`], if any.
    #[must_use]
    pub fn client_subnet(&self) -> Option<&ClientSubnet> {
        self.edns.as_ref().and_then(Edns0Opt::client_subnet)
    }

    /// Returns the first `EDNS0` `DNS` Cookie option from [`Self::edns`], if any.
    #[must_use]
    pub fn cookie(&self) -> Option<&crate::edns::DnsCookie> {
        self.edns.as_ref().and_then(Edns0Opt::cookie)
    }

    /// Returns the advertised `UDP` payload size (`512` if no `EDNS0` `OPT` is present).
    #[must_use]
    pub fn udp_payload_size(&self) -> u16 {
        self.edns.as_ref().map_or(512, |opt| opt.udp_payload_size)
    }
}

/// Decodes a complete DNS wire message (`RFC 1035` / `RFC 6891`).
///
/// Enforces `RFC 1035` compression pointer safety: pointers may only target prior offsets
/// (`12 <= target < current_offset`) and indirection depth is capped at `MAX_COMPRESSION_JUMPS = 16`.
///
/// # Errors
///
/// Returns [`WireError`] on truncated input, invalid pointers/loops, invalid `OPT` placement,
/// malformed `RDATA`, or trailing unconsumed bytes.
pub fn decode_message(bytes: &[u8]) -> Result<DnsMessage, WireError> {
    let mut header = DnsHeader::decode(bytes)?;
    let mut cursor = DNS_HEADER_LEN;

    let question_count = usize::from(header.qd_count);
    let answer_count = usize::from(header.an_count);
    let authority_count = usize::from(header.ns_count);
    let additional_count = usize::from(header.ar_count);
    let body_bytes = bytes.len() - DNS_HEADER_LEN;

    let mut questions = Vec::with_capacity(question_count.min(body_bytes / 5).min(16));
    for _ in 0..question_count {
        let (q, next) = DnsQuestion::decode(bytes, cursor)?;
        questions.push(q);
        cursor = next;
    }

    let mut answers = Vec::with_capacity(answer_count.min(body_bytes / 11).min(64));
    for _ in 0..answer_count {
        let (rr, next) = decode_standard_record(bytes, cursor)?;
        answers.push(rr);
        cursor = next;
    }

    let mut authorities = Vec::with_capacity(authority_count.min(body_bytes / 11).min(64));
    for _ in 0..authority_count {
        let (rr, next) = decode_standard_record(bytes, cursor)?;
        authorities.push(rr);
        cursor = next;
    }

    let mut additionals = Vec::with_capacity(additional_count.min(body_bytes / 11).min(64));
    let mut edns: Option<Edns0Opt> = None;

    for _ in 0..additional_count {
        let raw = DnsRecord::decode_raw_header(bytes, cursor)?;
        if raw.rtype == RecordType::OPT {
            if !raw.name.is_root() {
                return Err(WireError::InvalidOptRecord(
                    "OPT record owner name must be root '.'",
                ));
            }
            if edns.is_some() {
                return Err(WireError::InvalidOptRecord(
                    "message contains duplicate OPT records",
                ));
            }
            let rdata_slice = &bytes[raw.rdata_start..raw.rdata_start + raw.rdlength];
            let opt = Edns0Opt::decode_parts(raw.raw_class, raw.ttl, rdata_slice)?;
            let rcode_low = header.rcode.to_u16() & 0x000F;
            let full_rcode = (u16::from(opt.extended_rcode) << 4) | rcode_low;
            header.rcode = RCode::from_u16(full_rcode);
            edns = Some(opt);
        } else {
            let rdata = RData::decode(bytes, raw.rtype, raw.rdata_start, raw.rdlength)?;
            additionals.push(DnsRecord {
                name: raw.name,
                rtype: raw.rtype,
                rclass: RecordClass::from_u16(raw.raw_class),
                ttl: raw.ttl,
                rdata,
            });
        }
        cursor = raw.next_offset;
    }

    if cursor != bytes.len() {
        return Err(WireError::TrailingBytes {
            remaining: bytes.len() - cursor,
        });
    }

    Ok(DnsMessage {
        header,
        questions,
        answers,
        authorities,
        additionals,
        edns,
    })
}

fn decode_standard_record(bytes: &[u8], offset: usize) -> Result<(DnsRecord, usize), WireError> {
    let raw = DnsRecord::decode_raw_header(bytes, offset)?;
    if raw.rtype == RecordType::OPT {
        return Err(WireError::InvalidOptRecord(
            "OPT record is only permitted in the additional section",
        ));
    }
    let rdata = RData::decode(bytes, raw.rtype, raw.rdata_start, raw.rdlength)?;
    Ok((
        DnsRecord {
            name: raw.name,
            rtype: raw.rtype,
            rclass: RecordClass::from_u16(raw.raw_class),
            ttl: raw.ttl,
            rdata,
        },
        raw.next_offset,
    ))
}

/// Encodes a [`DnsMessage`] with `RFC 1035` domain name compression and `max_bytes` enforcement.
///
/// When the encoded message exceeds `max_bytes`:
/// 1. Non-`OPT` records in `additionals` are trimmed from the end while keeping `OPT` (without
///    setting `TC = 1` per `RFC 2181` §9).
/// 2. If it still exceeds `max_bytes`, `TC = 1` is set and `authorities`, then `answers`, are
///    trimmed from the end while preserving `questions` and `OPT` (if `OPT` fits).
/// 3. If even `questions` + `OPT` exceeds `max_bytes`, `OPT` is dropped (`TC = 1`).
///
/// # Errors
///
/// Returns [`WireError::MessageTooLarge`] if even the header + `questions` cannot fit within
/// `max_bytes`, or [`WireError`] if any record fails validation/encoding.
pub fn encode_message(msg: &DnsMessage, max_bytes: usize) -> Result<Vec<u8>, WireError> {
    let mut out = Vec::with_capacity(512);
    encode_message_into(msg, max_bytes, &mut out)?;
    Ok(out)
}

/// Encodes a [`DnsMessage`] with `RFC 1035` domain name compression and `max_bytes` enforcement
/// into caller-supplied buffer `out` (clearing `out` first and reusing its heap capacity).
///
/// # Errors
///
/// Returns [`WireError::MessageTooLarge`] if even the header + `questions` cannot fit within
/// `max_bytes`, or [`WireError`] if any record fails validation/encoding.
pub fn encode_message_into(
    msg: &DnsMessage,
    max_bytes: usize,
    out: &mut Vec<u8>,
) -> Result<(), WireError> {
    out.clear();
    if max_bytes < DNS_HEADER_LEN {
        return Err(WireError::MessageTooLarge {
            size: DNS_HEADER_LEN,
            max_bytes,
        });
    }

    encode_sections_into(
        &msg.header,
        msg.header.tc,
        &msg.questions,
        &msg.answers,
        &msg.authorities,
        &msg.additionals,
        msg.edns.as_ref(),
        out,
    )?;
    if out.len() <= max_bytes {
        return Ok(());
    }

    // Step 1: trim non-OPT additionals while preserving OPT (RFC 2181 §9: no TC=1 needed for optional glue).
    for add_keep in (0..msg.additionals.len()).rev() {
        encode_sections_into(
            &msg.header,
            msg.header.tc,
            &msg.questions,
            &msg.answers,
            &msg.authorities,
            &msg.additionals[..add_keep],
            msg.edns.as_ref(),
            out,
        )?;
        if out.len() <= max_bytes {
            return Ok(());
        }
    }

    // Step 2: trim authorities with TC = 1.
    for auth_keep in (0..msg.authorities.len()).rev() {
        encode_sections_into(
            &msg.header,
            true,
            &msg.questions,
            &msg.answers,
            &msg.authorities[..auth_keep],
            &[],
            msg.edns.as_ref(),
            out,
        )?;
        if out.len() <= max_bytes {
            return Ok(());
        }
    }

    // Step 3: trim answers with TC = 1.
    for ans_keep in (0..msg.answers.len()).rev() {
        encode_sections_into(
            &msg.header,
            true,
            &msg.questions,
            &msg.answers[..ans_keep],
            &[],
            &[],
            msg.edns.as_ref(),
            out,
        )?;
        if out.len() <= max_bytes {
            return Ok(());
        }
    }

    // Step 4: drop OPT if questions + OPT still exceed max_bytes.
    encode_sections_into(&msg.header, true, &msg.questions, &[], &[], &[], None, out)?;
    if out.len() <= max_bytes {
        return Ok(());
    }

    let size = out.len();
    out.clear();
    Err(WireError::MessageTooLarge { size, max_bytes })
}

#[allow(clippy::too_many_arguments)]
fn encode_sections_into(
    base_header: &DnsHeader,
    tc: bool,
    questions: &[DnsQuestion],
    answers: &[DnsRecord],
    authorities: &[DnsRecord],
    additionals: &[DnsRecord],
    edns: Option<&Edns0Opt>,
    out: &mut Vec<u8>,
) -> Result<(), WireError> {
    out.clear();
    let ar_total = additionals.len() + usize::from(edns.is_some());
    let mut header = *base_header;
    header.tc = tc;
    header.qd_count = u16::try_from(questions.len()).map_err(|_| WireError::InvalidRData {
        rtype: RecordType::ANY,
        reason: "question count exceeds u16::MAX".to_owned(),
    })?;
    header.an_count = u16::try_from(answers.len()).map_err(|_| WireError::InvalidRData {
        rtype: RecordType::ANY,
        reason: "answer count exceeds u16::MAX".to_owned(),
    })?;
    header.ns_count = u16::try_from(authorities.len()).map_err(|_| WireError::InvalidRData {
        rtype: RecordType::ANY,
        reason: "authority count exceeds u16::MAX".to_owned(),
    })?;
    header.ar_count = u16::try_from(ar_total).map_err(|_| WireError::InvalidRData {
        rtype: RecordType::ANY,
        reason: "additional count exceeds u16::MAX".to_owned(),
    })?;

    header.encode_into(out);

    let mut comp = CompressionTable::default();
    for q in questions {
        q.encode_into(out, &mut comp);
    }
    for rr in answers {
        rr.encode_into(out, &mut comp)?;
    }
    for rr in authorities {
        rr.encode_into(out, &mut comp)?;
    }
    for rr in additionals {
        rr.encode_into(out, &mut comp)?;
    }
    if let Some(opt) = edns {
        let ext_rcode = if base_header.rcode.to_u16() > 15 {
            Some(u8::try_from(base_header.rcode.to_u16() >> 4).unwrap_or(0))
        } else if opt.extended_rcode != 0 {
            Some(0)
        } else {
            None
        };
        opt.encode_record_into(out, ext_rcode)?;
    }

    Ok(())
}

/// Wraps an encoded DNS wire message in a 2-byte big-endian `TCP` length prefix (`RFC 1035` §4.2.2).
///
/// # Errors
///
/// Returns [`WireError::TcpFrameTooLarge`] if `msg_bytes.len() > 65535`.
pub fn encode_tcp_frame(msg_bytes: &[u8]) -> Result<Vec<u8>, WireError> {
    let len = u16::try_from(msg_bytes.len()).map_err(|_| WireError::TcpFrameTooLarge {
        len: msg_bytes.len(),
        max_len: MAX_TCP_FRAME_LEN,
    })?;
    let mut framed = Vec::with_capacity(2 + msg_bytes.len());
    framed.extend_from_slice(&len.to_be_bytes());
    framed.extend_from_slice(msg_bytes);
    Ok(framed)
}

/// Attempts to decode a single 2-byte length-prefixed `TCP` DNS frame from `buf`.
///
/// - Returns `Ok(None)` when `buf` holds fewer bytes than needed for the complete frame
///   (half-packet / partial read).
/// - Returns `Ok(Some((msg, consumed_bytes)))` when a complete frame was decoded, where
///   `consumed_bytes = 2 + frame_len` allows callers to advance over coalesced/pipelined frames.
///
/// # Errors
///
/// Returns [`WireError`] if a complete frame is present but its inner DNS message is malformed.
pub fn try_decode_tcp_frame(buf: &[u8]) -> Result<Option<(DnsMessage, usize)>, WireError> {
    if buf.len() < 2 {
        return Ok(None);
    }
    let frame_len = usize::from(u16::from_be_bytes([buf[0], buf[1]]));
    let total_len = 2 + frame_len;
    if buf.len() < total_len {
        return Ok(None);
    }
    let msg = decode_message(&buf[2..total_len])?;
    Ok(Some((msg, total_len)))
}
