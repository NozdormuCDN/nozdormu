//! Zero-allocation RFC 9204 static-table QPACK decoder and minimal response encoder.
//!
//! Advertises `SETTINGS_QPACK_MAX_TABLE_CAPACITY = 0` and `SETTINGS_QPACK_BLOCKED_STREAMS = 0`,
//! reusing [`nozdormu_edge_proxy::hpack_huffman_decode_into`] for the shared RFC 7541 Appendix B
//! Huffman alphabet.

use nozdormu_edge_proxy::hpack_huffman_decode_into;
use smallvec::SmallVec;

pub(crate) const H3_MAX_FIELD_SECTION_SIZE: usize = 64 * 1024;
const QPACK_ENTRY_OVERHEAD: usize = 32;

/// RFC 9204 Appendix A static table (0-indexed: entries `0..=98`).
#[rustfmt::skip]
pub(crate) const QPACK_STATIC_TABLE: [(&[u8], &[u8]); 99] = [
    (b":authority", b""),
    (b":path", b"/"),
    (b"age", b"0"),
    (b"content-disposition", b""),
    (b"content-length", b"0"),
    (b"cookie", b""),
    (b"date", b""),
    (b"etag", b""),
    (b"if-modified-since", b""),
    (b"if-none-match", b""),
    (b"last-modified", b""),
    (b"link", b""),
    (b"location", b""),
    (b"referer", b""),
    (b"set-cookie", b""),
    (b":method", b"CONNECT"),
    (b":method", b"DELETE"),
    (b":method", b"GET"),
    (b":method", b"HEAD"),
    (b":method", b"OPTIONS"),
    (b":method", b"POST"),
    (b":method", b"PUT"),
    (b":scheme", b"http"),
    (b":scheme", b"https"),
    (b":status", b"103"),
    (b":status", b"200"),
    (b":status", b"304"),
    (b":status", b"404"),
    (b":status", b"503"),
    (b"accept", b"*/*"),
    (b"accept", b"application/dns-message"),
    (b"accept-encoding", b"gzip, deflate, br"),
    (b"accept-ranges", b"bytes"),
    (b"access-control-allow-headers", b"cache-control"),
    (b"access-control-allow-headers", b"content-type"),
    (b"access-control-allow-origin", b"*"),
    (b"cache-control", b"max-age=0"),
    (b"cache-control", b"max-age=2592000"),
    (b"cache-control", b"max-age=604800"),
    (b"cache-control", b"no-cache"),
    (b"cache-control", b"no-store"),
    (b"cache-control", b"public, max-age=31536000"),
    (b"content-encoding", b"br"),
    (b"content-encoding", b"gzip"),
    (b"content-type", b"application/dns-message"),
    (b"content-type", b"application/javascript"),
    (b"content-type", b"application/json"),
    (b"content-type", b"application/x-www-form-urlencoded"),
    (b"content-type", b"image/gif"),
    (b"content-type", b"image/jpeg"),
    (b"content-type", b"image/png"),
    (b"content-type", b"text/css"),
    (b"content-type", b"text/html; charset=utf-8"),
    (b"content-type", b"text/plain"),
    (b"content-type", b"text/plain;charset=utf-8"),
    (b"range", b"bytes=0-"),
    (b"strict-transport-security", b"max-age=31536000"),
    (b"strict-transport-security", b"max-age=31536000; includesubdomains"),
    (b"strict-transport-security", b"max-age=31536000; includesubdomains; preload"),
    (b"vary", b"accept-encoding"),
    (b"vary", b"origin"),
    (b"x-content-type-options", b"nosniff"),
    (b"x-xss-protection", b"1; mode=block"),
    (b":status", b"100"),
    (b":status", b"204"),
    (b":status", b"206"),
    (b":status", b"302"),
    (b":status", b"400"),
    (b":status", b"403"),
    (b":status", b"421"),
    (b":status", b"425"),
    (b":status", b"500"),
    (b"accept-language", b""),
    (b"access-control-allow-credentials", b"FALSE"),
    (b"access-control-allow-credentials", b"TRUE"),
    (b"access-control-allow-headers", b"*"),
    (b"access-control-allow-methods", b"get"),
    (b"access-control-allow-methods", b"get, post, options"),
    (b"access-control-allow-methods", b"options"),
    (b"access-control-expose-headers", b"content-length"),
    (b"access-control-request-headers", b"content-type"),
    (b"access-control-request-method", b"get"),
    (b"access-control-request-method", b"post"),
    (b"alt-svc", b"clear"),
    (b"authorization", b""),
    (b"content-security-policy", b"script-src 'none'; object-src 'none'; base-uri 'none'"),
    (b"early-data", b"1"),
    (b"expect-ct", b""),
    (b"forwarded", b""),
    (b"if-range", b""),
    (b"origin", b""),
    (b"purpose", b"prefetch"),
    (b"server", b""),
    (b"timing-allow-origin", b"*"),
    (b"upgrade-insecure-requests", b"1"),
    (b"user-agent", b""),
    (b"x-forwarded-for", b""),
    (b"x-frame-options", b"deny"),
    (b"x-frame-options", b"sameorigin"),
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum H3HeaderError {
    /// QPACK wire violation or unexpected dynamic table reference (`QPACK_DECOMPRESSION_FAILED`).
    Decompression,
    /// Malformed HTTP/3 request header field section (`H3_MESSAGE_ERROR`).
    Message,
    /// Decoded field section exceeded `SETTINGS_MAX_FIELD_SECTION_SIZE`.
    ListTooLarge,
}

#[derive(Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct Span {
    pub(crate) start: u32,
    pub(crate) end: u32,
}

impl Span {
    #[inline]
    pub(crate) const fn absent() -> Self {
        Self {
            start: 0,
            end: u32::MAX,
        }
    }

    #[inline]
    pub(crate) const fn is_present(self) -> bool {
        self.end != u32::MAX
    }

    #[inline]
    pub(crate) fn slice(self, arena: &[u8]) -> &[u8] {
        if !self.is_present() {
            return &[];
        }
        &arena[self.start as usize..self.end as usize]
    }
}

/// Connection-reused arena-backed decoded HTTP/3 request header block.
pub(crate) struct DecodedH3Headers {
    pub(crate) arena: Vec<u8>,
    pub(crate) method: Span,
    pub(crate) scheme: Span,
    pub(crate) authority: Span,
    pub(crate) path: Span,
    pub(crate) host: Span,
    pub(crate) accept_encoding: Span,
    pub(crate) range: Span,
    pub(crate) content_length: Option<u64>,
    pub(crate) saw_regular: bool,
    pub(crate) list_size: usize,
    pub(crate) headers: SmallVec<[(Span, Span); 16]>,
}

impl Default for DecodedH3Headers {
    fn default() -> Self {
        Self::new()
    }
}

impl DecodedH3Headers {
    pub(crate) fn new() -> Self {
        Self {
            arena: Vec::with_capacity(4096),
            method: Span::absent(),
            scheme: Span::absent(),
            authority: Span::absent(),
            path: Span::absent(),
            host: Span::absent(),
            accept_encoding: Span::absent(),
            range: Span::absent(),
            content_length: None,
            saw_regular: false,
            list_size: 0,
            headers: SmallVec::new(),
        }
    }

    #[inline]
    pub(crate) fn clear(&mut self) {
        self.arena.clear();
        self.method = Span::absent();
        self.scheme = Span::absent();
        self.authority = Span::absent();
        self.path = Span::absent();
        self.host = Span::absent();
        self.accept_encoding = Span::absent();
        self.range = Span::absent();
        self.content_length = None;
        self.saw_regular = false;
        self.list_size = 0;
        self.headers.clear();
    }

    #[inline]
    pub(crate) fn method(&self) -> &[u8] {
        self.method.slice(&self.arena)
    }

    #[inline]
    pub(crate) fn authority(&self) -> &[u8] {
        if self.authority.is_present() {
            self.authority.slice(&self.arena)
        } else {
            self.host.slice(&self.arena)
        }
    }

    #[inline]
    pub(crate) fn path(&self) -> &[u8] {
        self.path.slice(&self.arena)
    }

    #[inline]
    pub(crate) fn accept_encoding(&self) -> Option<&str> {
        if !self.accept_encoding.is_present() {
            return None;
        }
        std::str::from_utf8(self.accept_encoding.slice(&self.arena)).ok()
    }

    #[inline]
    pub(crate) fn range(&self) -> Option<&str> {
        if !self.range.is_present() {
            return None;
        }
        std::str::from_utf8(self.range.slice(&self.arena)).ok()
    }

    fn push_pair(
        &mut self,
        name: Span,
        val: Span,
        is_trailers: bool,
        already_valid: bool,
    ) -> Result<(), H3HeaderError> {
        let name_len = (name.end - name.start) as usize;
        let val_len = (val.end - val.start) as usize;
        self.list_size = self
            .list_size
            .saturating_add(name_len)
            .saturating_add(val_len)
            .saturating_add(QPACK_ENTRY_OVERHEAD);
        if self.list_size > H3_MAX_FIELD_SECTION_SIZE {
            return Err(H3HeaderError::ListTooLarge);
        }

        let nbytes = &self.arena[name.start as usize..name.end as usize];
        let vbytes = &self.arena[val.start as usize..val.end as usize];
        if nbytes.is_empty() || (!already_valid && !is_valid_h3_header_name(nbytes)) {
            return Err(H3HeaderError::Message);
        }
        if !already_valid && !is_valid_h3_header_value(vbytes) {
            return Err(H3HeaderError::Message);
        }

        if nbytes[0] == b':' {
            if is_trailers || self.saw_regular {
                return Err(H3HeaderError::Message);
            }
            match nbytes {
                b":method" => {
                    if self.method.is_present()
                        || vbytes.is_empty()
                        || (!already_valid && !is_valid_token(vbytes))
                    {
                        return Err(H3HeaderError::Message);
                    }
                    self.method = val;
                }
                b":scheme" => {
                    if self.scheme.is_present() || vbytes.is_empty() {
                        return Err(H3HeaderError::Message);
                    }
                    self.scheme = val;
                }
                b":authority" => {
                    if self.authority.is_present() || vbytes.is_empty() {
                        return Err(H3HeaderError::Message);
                    }
                    self.authority = val;
                }
                b":path" => {
                    if self.path.is_present() || vbytes.is_empty() {
                        return Err(H3HeaderError::Message);
                    }
                    self.path = val;
                }
                _ => return Err(H3HeaderError::Message),
            }
            return Ok(());
        }

        self.saw_regular = true;
        match nbytes {
            b"connection" | b"keep-alive" | b"proxy-connection" | b"transfer-encoding"
            | b"upgrade" => {
                return Err(H3HeaderError::Message);
            }
            b"te" => {
                for tok in vbytes.split(|&b| b == b',') {
                    let trimmed = trim_ascii_ows(tok);
                    if !trimmed.eq_ignore_ascii_case(b"trailers") {
                        return Err(H3HeaderError::Message);
                    }
                }
            }
            b"host" => {
                if self.host.is_present() || vbytes.is_empty() {
                    return Err(H3HeaderError::Message);
                }
                self.host = val;
            }
            b"content-length" => {
                let cl = parse_strict_u64(vbytes).ok_or(H3HeaderError::Message)?;
                if let Some(prev) = self.content_length
                    && prev != cl
                {
                    return Err(H3HeaderError::Message);
                }
                self.content_length = Some(cl);
            }
            b"accept-encoding" => {
                if !self.accept_encoding.is_present() {
                    self.accept_encoding = val;
                }
            }
            b"range" if !self.range.is_present() => {
                self.range = val;
            }
            _ => {}
        }
        self.headers.push((name, val));
        Ok(())
    }

    fn validate_request(&self, is_trailers: bool) -> Result<(), H3HeaderError> {
        if is_trailers {
            return Ok(());
        }
        if !self.method.is_present() {
            return Err(H3HeaderError::Message);
        }
        if self.method() == b"CONNECT" {
            if self.scheme.is_present() || self.path.is_present() || !self.authority.is_present() {
                return Err(H3HeaderError::Message);
            }
            return Ok(());
        }
        if !self.scheme.is_present() || !self.path.is_present() {
            return Err(H3HeaderError::Message);
        }
        let scheme = self.scheme.slice(&self.arena);
        if (scheme.eq_ignore_ascii_case(b"http") || scheme.eq_ignore_ascii_case(b"https"))
            && !self.authority.is_present()
            && !self.host.is_present()
        {
            return Err(H3HeaderError::Message);
        }
        if self.authority.is_present()
            && self.host.is_present()
            && !self
                .authority
                .slice(&self.arena)
                .eq_ignore_ascii_case(self.host.slice(&self.arena))
        {
            return Err(H3HeaderError::Message);
        }
        Ok(())
    }
}

/// Decodes a QPACK-encoded HTTP/3 header block (requiring static-table-only encoding).
pub(crate) fn decode_qpack_field_section(
    src: &[u8],
    out: &mut DecodedH3Headers,
    is_trailers: bool,
) -> Result<(), H3HeaderError> {
    out.clear();
    let mut pos = 0usize;

    // RFC 9204 §4.5.1 Encoded Field Section Prefix: Required Insert Count (8+) and S + Delta Base (7+).
    let required_insert_count = decode_int(src, &mut pos, 8)?;
    let sign_byte = *src.get(pos).ok_or(H3HeaderError::Decompression)?;
    let sign = (sign_byte & 0x80) != 0;
    let delta_base = decode_int(src, &mut pos, 7)?;
    if required_insert_count != 0 || sign || delta_base != 0 {
        return Err(H3HeaderError::Decompression);
    }

    let mut first_msg_err: Option<H3HeaderError> = None;

    while pos < src.len() {
        let b = src[pos];
        if b & 0x80 != 0 {
            // Indexed Field Line (1 T idx(6+)) — T MUST be 1 (static table).
            if b & 0x40 == 0 {
                return Err(H3HeaderError::Decompression);
            }
            let idx = decode_int(src, &mut pos, 6)?;
            let &(k, v) = QPACK_STATIC_TABLE
                .get(idx)
                .ok_or(H3HeaderError::Decompression)?;
            let ns = push_slice(&mut out.arena, k)?;
            let vs = push_slice(&mut out.arena, v)?;
            if let Err(err) = out.push_pair(ns, vs, is_trailers, true) {
                if matches!(
                    err,
                    H3HeaderError::ListTooLarge | H3HeaderError::Decompression
                ) {
                    return Err(err);
                }
                first_msg_err.get_or_insert(err);
            }
        } else if b & 0x40 != 0 {
            // Literal Field Line with Name Reference (0 1 N T idx(4+)) — T MUST be 1 (static table).
            if b & 0x10 == 0 {
                return Err(H3HeaderError::Decompression);
            }
            let idx = decode_int(src, &mut pos, 4)?;
            let &(k, _) = QPACK_STATIC_TABLE
                .get(idx)
                .ok_or(H3HeaderError::Decompression)?;
            let ns = push_slice(&mut out.arena, k)?;
            let vs = decode_str_into(src, &mut pos, 7, &mut out.arena)?;
            if let Err(err) = out.push_pair(ns, vs, is_trailers, false) {
                if matches!(
                    err,
                    H3HeaderError::ListTooLarge | H3HeaderError::Decompression
                ) {
                    return Err(err);
                }
                first_msg_err.get_or_insert(err);
            }
        } else if b & 0x20 != 0 {
            // Literal Field Line with Literal Name (0 0 1 N H len(3+)).
            let is_huff = (b & 0x08) != 0;
            let ns = decode_str_with_flag(src, &mut pos, 3, is_huff, &mut out.arena)?;
            let vs = decode_str_into(src, &mut pos, 7, &mut out.arena)?;
            if let Err(err) = out.push_pair(ns, vs, is_trailers, false) {
                if matches!(
                    err,
                    H3HeaderError::ListTooLarge | H3HeaderError::Decompression
                ) {
                    return Err(err);
                }
                first_msg_err.get_or_insert(err);
            }
        } else {
            // Indexed Post-Base (0001) or Literal Post-Base Name Ref (0000) reference dynamic table.
            return Err(H3HeaderError::Decompression);
        }
    }

    if let Some(err) = first_msg_err {
        return Err(err);
    }
    out.validate_request(is_trailers)
}

#[inline]
pub(crate) fn encode_qpack_prefix(dst: &mut Vec<u8>) {
    dst.push(0x00);
    dst.push(0x00);
}

#[inline]
pub(crate) fn encode_qpack_static_index(dst: &mut Vec<u8>, idx: usize) {
    encode_int(dst, idx, 6, 0xc0);
}

#[inline]
pub(crate) fn encode_qpack_status(dst: &mut Vec<u8>, status: u16) {
    match status {
        100 => encode_qpack_static_index(dst, 63),
        103 => dst.push(0xc0 | 0x18),
        200 => dst.push(0xc0 | 0x19),
        204 => {
            dst.push(0xff);
            dst.push(1);
        }
        206 => {
            dst.push(0xff);
            dst.push(2);
        }
        302 => {
            dst.push(0xff);
            dst.push(3);
        }
        304 => dst.push(0xc0 | 0x1a),
        400 => {
            dst.push(0xff);
            dst.push(4);
        }
        403 => {
            dst.push(0xff);
            dst.push(5);
        }
        404 => dst.push(0xc0 | 0x1b),
        421 => {
            dst.push(0xff);
            dst.push(6);
        }
        425 => {
            dst.push(0xff);
            dst.push(7);
        }
        500 => {
            dst.push(0xff);
            dst.push(8);
        }
        503 => dst.push(0xc0 | 0x1c),
        _ => {
            let mut buf = [0u8; 3];
            buf[0] = b'0' + u8::try_from((status / 100) % 10).unwrap_or(0);
            buf[1] = b'0' + u8::try_from((status / 10) % 10).unwrap_or(0);
            buf[2] = b'0' + u8::try_from(status % 10).unwrap_or(0);
            encode_qpack_static_name_literal(dst, 24, &buf);
        }
    }
}

#[inline]
pub(crate) fn encode_qpack_content_type(dst: &mut Vec<u8>, ct: &[u8]) {
    let idx = match ct {
        b"application/javascript" => Some(45),
        b"application/json" => Some(46),
        b"image/gif" => Some(48),
        b"image/jpeg" => Some(49),
        b"image/png" => Some(50),
        b"text/css" => Some(51),
        b"text/html; charset=utf-8" => Some(52),
        b"text/plain" => Some(53),
        b"text/plain;charset=utf-8" => Some(54),
        _ => None,
    };
    if let Some(i) = idx {
        dst.push(0xc0 | i);
    } else {
        encode_qpack_static_name_literal(dst, 44, ct);
    }
}

#[inline]
pub(crate) fn encode_qpack_content_length(dst: &mut Vec<u8>, len: u64) {
    if len == 0 {
        dst.push(0xc0 | 4);
        return;
    }
    let mut num = [0u8; 20];
    let bytes = fmt_u64_stack(len, &mut num);
    dst.push(0x50 | 4);
    encode_literal_str(dst, bytes, 7, 0x00);
}

#[inline]
pub(crate) fn encode_qpack_static_name_literal(dst: &mut Vec<u8>, name_idx: usize, val: &[u8]) {
    encode_int(dst, name_idx, 4, 0x50);
    encode_literal_str(dst, val, 7, 0x00);
}

#[inline]
pub(crate) fn encode_qpack_literal_header(dst: &mut Vec<u8>, name: &[u8], val: &[u8]) {
    if name == b"content-length" {
        encode_qpack_static_name_literal(dst, 4, val);
    } else if name == b"content-type" {
        encode_qpack_content_type(dst, val);
    } else if name == b"alt-svc" && val == b"clear" {
        encode_qpack_static_index(dst, 83);
    } else if name == b"alt-svc" {
        encode_qpack_static_name_literal(dst, 83, val);
    } else {
        encode_literal_str(dst, name, 3, 0x20);
        encode_literal_str(dst, val, 7, 0x00);
    }
}

#[inline]
pub(crate) fn write_quic_varint(dst: &mut Vec<u8>, val: u64) {
    if val < (1 << 6) {
        dst.push(u8::try_from(val).unwrap_or(0));
    } else if val < (1 << 14) {
        let b = (u16::try_from(val).unwrap_or(0) | 0x4000).to_be_bytes();
        dst.extend_from_slice(&b);
    } else if val < (1 << 30) {
        let b = (u32::try_from(val).unwrap_or(0) | 0x8000_0000).to_be_bytes();
        dst.extend_from_slice(&b);
    } else {
        let b = (val | 0xc000_0000_0000_0000).to_be_bytes();
        dst.extend_from_slice(&b);
    }
}

#[inline]
pub(crate) fn read_quic_varint(src: &[u8]) -> Option<(u64, usize)> {
    let first = *src.first()?;
    let prefix = first >> 6;
    let len = 1usize << prefix;
    if src.len() < len {
        return None;
    }
    let val = match len {
        1 => u64::from(first & 0x3f),
        2 => u64::from(u16::from_be_bytes([first & 0x3f, src[1]])),
        4 => u64::from(u32::from_be_bytes([first & 0x3f, src[1], src[2], src[3]])),
        8 => u64::from_be_bytes([
            first & 0x3f,
            src[1],
            src[2],
            src[3],
            src[4],
            src[5],
            src[6],
            src[7],
        ]),
        _ => return None,
    };
    Some((val, len))
}

#[inline]
pub(crate) fn fmt_u64_stack(mut val: u64, buf: &mut [u8; 20]) -> &[u8] {
    if val == 0 {
        buf[19] = b'0';
        return &buf[19..];
    }
    let mut pos = buf.len();
    while val > 0 {
        pos -= 1;
        buf[pos] = b'0' + u8::try_from(val % 10).unwrap_or(0);
        val /= 10;
    }
    &buf[pos..]
}

#[inline]
fn encode_int(dst: &mut Vec<u8>, value: usize, prefix_bits: u8, prefix_mask: u8) {
    let max_prefix = (1usize << prefix_bits) - 1;
    if value < max_prefix {
        dst.push(prefix_mask | u8::try_from(value).unwrap_or(0));
        return;
    }
    dst.push(prefix_mask | u8::try_from(max_prefix).unwrap_or(0));
    let mut rem = value - max_prefix;
    while rem >= 128 {
        dst.push(u8::try_from((rem & 0x7f) | 0x80).unwrap_or(0));
        rem >>= 7;
    }
    dst.push(u8::try_from(rem).unwrap_or(0));
}

#[inline]
fn encode_literal_str(dst: &mut Vec<u8>, val: &[u8], prefix_bits: u8, prefix_mask: u8) {
    encode_int(dst, val.len(), prefix_bits, prefix_mask);
    dst.extend_from_slice(val);
}

#[inline]
fn push_slice(arena: &mut Vec<u8>, bytes: &[u8]) -> Result<Span, H3HeaderError> {
    let start = u32::try_from(arena.len()).map_err(|_| H3HeaderError::ListTooLarge)?;
    arena.extend_from_slice(bytes);
    let end = u32::try_from(arena.len()).map_err(|_| H3HeaderError::ListTooLarge)?;
    Ok(Span { start, end })
}

#[inline]
fn decode_int(src: &[u8], pos: &mut usize, prefix_bits: u8) -> Result<usize, H3HeaderError> {
    let max_prefix = (1usize << prefix_bits) - 1;
    let first = *src.get(*pos).ok_or(H3HeaderError::Decompression)?;
    *pos += 1;
    let val = usize::from(first) & max_prefix;
    if val < max_prefix {
        return Ok(val);
    }
    let mut acc = val;
    let mut shift = 0u32;
    loop {
        let b = *src.get(*pos).ok_or(H3HeaderError::Decompression)?;
        *pos += 1;
        if shift >= usize::BITS {
            return Err(H3HeaderError::Decompression);
        }
        let add = usize::from(b & 0x7f)
            .checked_shl(shift)
            .ok_or(H3HeaderError::Decompression)?;
        acc = acc.checked_add(add).ok_or(H3HeaderError::Decompression)?;
        if b & 0x80 == 0 {
            return Ok(acc);
        }
        shift += 7;
    }
}

#[inline]
fn decode_str_into(
    src: &[u8],
    pos: &mut usize,
    prefix_bits: u8,
    arena: &mut Vec<u8>,
) -> Result<Span, H3HeaderError> {
    let first = *src.get(*pos).ok_or(H3HeaderError::Decompression)?;
    let is_huffman = (first & (1u8 << prefix_bits)) != 0;
    decode_str_with_flag(src, pos, prefix_bits, is_huffman, arena)
}

#[inline]
fn decode_str_with_flag(
    src: &[u8],
    pos: &mut usize,
    prefix_bits: u8,
    is_huffman: bool,
    arena: &mut Vec<u8>,
) -> Result<Span, H3HeaderError> {
    let len = decode_int(src, pos, prefix_bits)?;
    let end = pos.checked_add(len).ok_or(H3HeaderError::Decompression)?;
    let raw = src.get(*pos..end).ok_or(H3HeaderError::Decompression)?;
    *pos = end;

    let start = u32::try_from(arena.len()).map_err(|_| H3HeaderError::ListTooLarge)?;
    if is_huffman {
        hpack_huffman_decode_into(raw, arena).map_err(|()| H3HeaderError::Decompression)?;
    } else {
        arena.extend_from_slice(raw);
    }
    let out_end = u32::try_from(arena.len()).map_err(|_| H3HeaderError::ListTooLarge)?;
    Ok(Span {
        start,
        end: out_end,
    })
}

#[inline]
fn trim_ascii_ows(mut s: &[u8]) -> &[u8] {
    while let Some((&b, rest)) = s.split_first() {
        if b == b' ' || b == b'\t' {
            s = rest;
        } else {
            break;
        }
    }
    while let Some((&b, rest)) = s.split_last() {
        if b == b' ' || b == b'\t' {
            s = rest;
        } else {
            break;
        }
    }
    s
}

#[inline]
fn is_valid_h3_header_name(name: &[u8]) -> bool {
    if name.is_empty() {
        return false;
    }
    let start = usize::from(name[0] == b':');
    if start == 1 && name.len() == 1 {
        return false;
    }
    name[start..].iter().all(|&b| {
        b.is_ascii_lowercase()
            || b.is_ascii_digit()
            || matches!(
                b,
                b'!' | b'#'
                    | b'$'
                    | b'%'
                    | b'&'
                    | b'\''
                    | b'*'
                    | b'+'
                    | b'-'
                    | b'.'
                    | b'^'
                    | b'_'
                    | b'`'
                    | b'|'
                    | b'~'
            )
    })
}

#[inline]
fn is_valid_token(val: &[u8]) -> bool {
    val.iter().all(|&b| {
        b.is_ascii_alphanumeric()
            || matches!(
                b,
                b'!' | b'#'
                    | b'$'
                    | b'%'
                    | b'&'
                    | b'\''
                    | b'*'
                    | b'+'
                    | b'-'
                    | b'.'
                    | b'^'
                    | b'_'
                    | b'`'
                    | b'|'
                    | b'~'
            )
    })
}

#[inline]
fn is_valid_h3_header_value(val: &[u8]) -> bool {
    if val.first().is_some_and(|&b| b == b' ' || b == b'\t')
        || val.last().is_some_and(|&b| b == b' ' || b == b'\t')
    {
        return false;
    }
    val.iter().all(|&b| b != 0 && b != b'\r' && b != b'\n')
}

#[inline]
fn parse_strict_u64(bytes: &[u8]) -> Option<u64> {
    if bytes.is_empty() {
        return None;
    }
    let mut acc: u64 = 0;
    for &b in bytes {
        if !b.is_ascii_digit() {
            return None;
        }
        acc = acc.checked_mul(10)?.checked_add(u64::from(b - b'0'))?;
    }
    Some(acc)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encodes_and_decodes_static_indices_across_prefix_boundary() {
        let mut block = Vec::new();
        encode_qpack_prefix(&mut block);
        // :method GET (17), :scheme https (23), :path / (1), :status 204 (64 >= 63)
        encode_qpack_static_index(&mut block, 17);
        encode_qpack_static_index(&mut block, 23);
        encode_qpack_static_index(&mut block, 1);
        assert_eq!(&block, &[0x00, 0x00, 0xc0 | 0x11, 0xc0 | 0x17, 0xc0 | 0x01]);
        encode_qpack_static_name_literal(&mut block, 0, b"127.0.0.1");

        let mut dec = DecodedH3Headers::new();
        decode_qpack_field_section(&block, &mut dec, false).unwrap();
        assert_eq!(dec.method(), b"GET");
        assert_eq!(dec.path(), b"/");

        block.clear();
        encode_qpack_prefix(&mut block);
        encode_qpack_status(&mut block, 200);
        encode_qpack_content_type(&mut block, b"text/plain");
        assert_eq!(&block, &[0x00, 0x00, 0xd9, 0xf5]);

        block.clear();
        encode_qpack_prefix(&mut block);
        encode_qpack_status(&mut block, 204);
        assert_eq!(&block, &[0x00, 0x00, 0xff, 0x01]);
        decode_qpack_field_section(&block, &mut dec, true).unwrap_err();
    }

    #[test]
    fn decodes_huffman_name_and_value_and_rejects_dynamic_refs() {
        let mut block = Vec::new();
        encode_qpack_prefix(&mut block);
        encode_qpack_static_index(&mut block, 17); // :method GET
        encode_qpack_static_index(&mut block, 23); // :scheme https
        encode_qpack_static_index(&mut block, 1); // :path /
        // Literal static name ref 0 (:authority) with huffman "www.example.com"
        block.extend_from_slice(&[
            0x50, 0x8c, 0xf1, 0xe3, 0xc2, 0xe5, 0xf2, 0x3a, 0x6b, 0xa0, 0xab, 0x90, 0xf4, 0xff,
        ]);
        let mut dec = DecodedH3Headers::new();
        decode_qpack_field_section(&block, &mut dec, false).unwrap();
        assert_eq!(dec.authority(), b"www.example.com");

        // Dynamic table reference (RIC != 0) must fail with Decompression error.
        let dyn_ref = [0x01, 0x00, 0x80];
        assert_eq!(
            decode_qpack_field_section(&dyn_ref, &mut dec, false),
            Err(H3HeaderError::Decompression)
        );
        // Indexed dynamic table line (T=0) must fail with Decompression error.
        let dyn_line = [0x00, 0x00, 0x80];
        assert_eq!(
            decode_qpack_field_section(&dyn_line, &mut dec, false),
            Err(H3HeaderError::Decompression)
        );
    }

    #[test]
    fn rejects_forbidden_headers_and_te_non_trailers() {
        let mut block = Vec::new();
        encode_qpack_prefix(&mut block);
        encode_qpack_static_index(&mut block, 17);
        encode_qpack_static_index(&mut block, 23);
        encode_qpack_static_index(&mut block, 1);
        encode_qpack_literal_header(&mut block, b"connection", b"keep-alive");
        let mut dec = DecodedH3Headers::new();
        assert_eq!(
            decode_qpack_field_section(&block, &mut dec, false),
            Err(H3HeaderError::Message)
        );

        block.clear();
        encode_qpack_prefix(&mut block);
        encode_qpack_static_index(&mut block, 17);
        encode_qpack_static_index(&mut block, 23);
        encode_qpack_static_index(&mut block, 1);
        encode_qpack_literal_header(&mut block, b"te", b"gzip");
        assert_eq!(
            decode_qpack_field_section(&block, &mut dec, false),
            Err(H3HeaderError::Message)
        );

        block.clear();
        encode_qpack_prefix(&mut block);
        encode_qpack_static_index(&mut block, 17);
        encode_qpack_static_index(&mut block, 23);
        encode_qpack_static_index(&mut block, 1);
        encode_qpack_static_name_literal(&mut block, 0, b"127.0.0.1");
        encode_qpack_literal_header(&mut block, b"te", b"trailers");
        decode_qpack_field_section(&block, &mut dec, false).unwrap();
    }

    #[test]
    fn rejects_missing_or_empty_authority_on_http_https() {
        let mut dec = DecodedH3Headers::new();
        // h3spec illegalHeader0: :method GET, :scheme https, :path / (no :authority or host)
        let missing_auth = [0x00, 0x00, 0xd1, 0xd7, 0xc1];
        assert_eq!(
            decode_qpack_field_section(&missing_auth, &mut dec, false),
            Err(H3HeaderError::Message)
        );

        // Empty :authority must also be rejected.
        let mut empty_auth = Vec::new();
        encode_qpack_prefix(&mut empty_auth);
        encode_qpack_static_index(&mut empty_auth, 17);
        encode_qpack_static_index(&mut empty_auth, 23);
        encode_qpack_static_index(&mut empty_auth, 1);
        encode_qpack_static_name_literal(&mut empty_auth, 0, b"");
        assert_eq!(
            decode_qpack_field_section(&empty_auth, &mut dec, false),
            Err(H3HeaderError::Message)
        );

        // Host header satisfies authority requirement when :authority is absent.
        let mut with_host = Vec::new();
        encode_qpack_prefix(&mut with_host);
        encode_qpack_static_index(&mut with_host, 17);
        encode_qpack_static_index(&mut with_host, 23);
        encode_qpack_static_index(&mut with_host, 1);
        encode_qpack_literal_header(&mut with_host, b"host", b"127.0.0.1");
        decode_qpack_field_section(&with_host, &mut dec, false).unwrap();
        assert_eq!(dec.authority(), b"127.0.0.1");
    }
}
