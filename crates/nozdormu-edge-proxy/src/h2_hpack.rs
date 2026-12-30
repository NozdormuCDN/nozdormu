//! Zero-allocation RFC 7541 HPACK decoder (arena-backed spans + 4-bit nibble DFA Huffman
//! decoding) and minimal response encoder with a 1-slot dynamic `content-type` cache.

use std::collections::VecDeque;
use std::sync::OnceLock;

use bytes::Bytes;
use smallvec::SmallVec;

pub(crate) const HPACK_MAX_HEADER_LIST_SIZE: usize = 64 * 1024;
const HPACK_DEFAULT_TABLE_SIZE: usize = 4096;
const HPACK_ENTRY_OVERHEAD: usize = 32;

/// RFC 7541 Appendix A static table (indices 1..=61 stored at `index - 1`).
pub(crate) const STATIC_TABLE: [(&[u8], &[u8]); 61] = [
    (b":authority", b""),
    (b":method", b"GET"),
    (b":method", b"POST"),
    (b":path", b"/"),
    (b":path", b"/index.html"),
    (b":scheme", b"http"),
    (b":scheme", b"https"),
    (b":status", b"200"),
    (b":status", b"204"),
    (b":status", b"206"),
    (b":status", b"304"),
    (b":status", b"400"),
    (b":status", b"404"),
    (b":status", b"500"),
    (b"accept-charset", b""),
    (b"accept-encoding", b"gzip, deflate"),
    (b"accept-language", b""),
    (b"accept-ranges", b""),
    (b"accept", b""),
    (b"access-control-allow-origin", b""),
    (b"age", b""),
    (b"allow", b""),
    (b"authorization", b""),
    (b"cache-control", b""),
    (b"content-disposition", b""),
    (b"content-encoding", b""),
    (b"content-language", b""),
    (b"content-length", b""),
    (b"content-location", b""),
    (b"content-range", b""),
    (b"content-type", b""),
    (b"cookie", b""),
    (b"date", b""),
    (b"etag", b""),
    (b"expect", b""),
    (b"expires", b""),
    (b"from", b""),
    (b"host", b""),
    (b"if-match", b""),
    (b"if-modified-since", b""),
    (b"if-none-match", b""),
    (b"if-range", b""),
    (b"if-unmodified-since", b""),
    (b"last-modified", b""),
    (b"link", b""),
    (b"location", b""),
    (b"max-forwards", b""),
    (b"proxy-authenticate", b""),
    (b"proxy-authorization", b""),
    (b"range", b""),
    (b"referer", b""),
    (b"refresh", b""),
    (b"retry-after", b""),
    (b"server", b""),
    (b"set-cookie", b""),
    (b"strict-transport-security", b""),
    (b"transfer-encoding", b""),
    (b"user-agent", b""),
    (b"vary", b""),
    (b"via", b""),
    (b"www-authenticate", b""),
];

/// RFC 7541 Appendix B Huffman codes (MSB-aligned in `code` with bit length `ENCODE_CODE_LENGTHS`).
#[rustfmt::skip]
#[allow(clippy::unreadable_literal)]
const ENCODE_CODES: [u32; 256] = [
    0x1ff8, 0x7fffd8, 0xfffffe2, 0xfffffe3, 0xfffffe4, 0xfffffe5, 0xfffffe6, 0xfffffe7,
    0xfffffe8, 0xffffea, 0x3ffffffc, 0xfffffe9, 0xfffffea, 0x3ffffffd, 0xfffffeb, 0xfffffec,
    0xfffffed, 0xfffffee, 0xfffffef, 0xffffff0, 0xffffff1, 0xffffff2, 0x3ffffffe, 0xffffff3,
    0xffffff4, 0xffffff5, 0xffffff6, 0xffffff7, 0xffffff8, 0xffffff9, 0xffffffa, 0xffffffb,
    0x14, 0x3f8, 0x3f9, 0xffa, 0x1ff9, 0x15, 0xf8, 0x7fa,
    0x3fa, 0x3fb, 0xf9, 0x7fb, 0xfa, 0x16, 0x17, 0x18,
    0x0, 0x1, 0x2, 0x19, 0x1a, 0x1b, 0x1c, 0x1d,
    0x1e, 0x1f, 0x5c, 0xfb, 0x7ffc, 0x20, 0xffb, 0x3fc,
    0x1ffa, 0x21, 0x5d, 0x5e, 0x5f, 0x60, 0x61, 0x62,
    0x63, 0x64, 0x65, 0x66, 0x67, 0x68, 0x69, 0x6a,
    0x6b, 0x6c, 0x6d, 0x6e, 0x6f, 0x70, 0x71, 0x72,
    0xfc, 0x73, 0xfd, 0x1ffb, 0x7fff0, 0x1ffc, 0x3ffc, 0x22,
    0x7ffd, 0x3, 0x23, 0x4, 0x24, 0x5, 0x25, 0x26,
    0x27, 0x6, 0x74, 0x75, 0x28, 0x29, 0x2a, 0x7,
    0x2b, 0x76, 0x2c, 0x8, 0x9, 0x2d, 0x77, 0x78,
    0x79, 0x7a, 0x7b, 0x7ffe, 0x7fc, 0x3ffd, 0x1ffd, 0xffffffc,
    0xfffe6, 0x3fffd2, 0xfffe7, 0xfffe8, 0x3fffd3, 0x3fffd4, 0x3fffd5, 0x7fffd9,
    0x3fffd6, 0x7fffda, 0x7fffdb, 0x7fffdc, 0x7fffdd, 0x7fffde, 0xffffeb, 0x7fffdf,
    0xffffec, 0xffffed, 0x3fffd7, 0x7fffe0, 0xffffee, 0x7fffe1, 0x7fffe2, 0x7fffe3,
    0x7fffe4, 0x1fffdc, 0x3fffd8, 0x7fffe5, 0x3fffd9, 0x7fffe6, 0x7fffe7, 0xffffef,
    0x3fffda, 0x1fffdd, 0xfffe9, 0x3fffdb, 0x3fffdc, 0x7fffe8, 0x7fffe9, 0x1fffde,
    0x7fffea, 0x3fffdd, 0x3fffde, 0xfffff0, 0x1fffdf, 0x3fffdf, 0x7fffeb, 0x7fffec,
    0x1fffe0, 0x1fffe1, 0x3fffe0, 0x1fffe2, 0x7fffed, 0x3fffe1, 0x7fffee, 0x7fffef,
    0xfffea, 0x3fffe2, 0x3fffe3, 0x3fffe4, 0x7ffff0, 0x3fffe5, 0x3fffe6, 0x7ffff1,
    0x3ffffe0, 0x3ffffe1, 0xfffeb, 0x7fff1, 0x3fffe7, 0x7ffff2, 0x3fffe8, 0x1ffffec,
    0x3ffffe2, 0x3ffffe3, 0x3ffffe4, 0x7ffffde, 0x7ffffdf, 0x3ffffe5, 0xfffff1, 0x1ffffed,
    0x7fff2, 0x1fffe3, 0x3ffffe6, 0x7ffffe0, 0x7ffffe1, 0x3ffffe7, 0x7ffffe2, 0xfffff2,
    0x1fffe4, 0x1fffe5, 0x3ffffe8, 0x3ffffe9, 0xffffffd, 0x7ffffe3, 0x7ffffe4, 0x7ffffe5,
    0xfffec, 0xfffff3, 0xfffed, 0x1fffe6, 0x3fffe9, 0x1fffe7, 0x1fffe8, 0x7ffff3,
    0x3fffea, 0x3fffeb, 0x1ffffee, 0x1ffffef, 0xfffff4, 0xfffff5, 0x3ffffea, 0x7ffff4,
    0x3ffffeb, 0x7ffffe6, 0x3ffffec, 0x3ffffed, 0x7ffffe7, 0x7ffffe8, 0x7ffffe9, 0x7ffffea,
    0x7ffffeb, 0xffffffe, 0x7ffffec, 0x7ffffed, 0x7ffffee, 0x7ffffef, 0x7fffff0, 0x3ffffee,
];

#[rustfmt::skip]
const ENCODE_CODE_LENGTHS: [u8; 256] = [
    13, 23, 28, 28, 28, 28, 28, 28, 28, 24, 30, 28, 28, 30, 28, 28,
    28, 28, 28, 28, 28, 28, 30, 28, 28, 28, 28, 28, 28, 28, 28, 28,
    6, 10, 10, 12, 13, 6, 8, 11, 10, 10, 8, 11, 8, 6, 6, 6,
    5, 5, 5, 6, 6, 6, 6, 6, 6, 6, 7, 8, 15, 6, 12, 10,
    13, 6, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7,
    7, 7, 7, 7, 7, 7, 7, 7, 8, 7, 8, 13, 19, 13, 14, 6,
    15, 5, 6, 5, 6, 5, 6, 6, 6, 5, 7, 7, 6, 6, 6, 5,
    6, 7, 6, 5, 5, 6, 7, 7, 7, 7, 7, 15, 11, 14, 13, 28,
    20, 22, 20, 20, 22, 22, 22, 23, 22, 23, 23, 23, 23, 23, 24, 23,
    24, 24, 22, 23, 24, 23, 23, 23, 23, 21, 22, 23, 22, 23, 23, 24,
    22, 21, 20, 22, 22, 23, 23, 21, 23, 22, 22, 24, 21, 22, 23, 23,
    21, 21, 22, 21, 23, 22, 23, 23, 20, 22, 22, 22, 23, 22, 22, 23,
    26, 26, 20, 19, 22, 23, 22, 25, 26, 26, 26, 27, 27, 26, 24, 25,
    19, 21, 26, 27, 27, 26, 27, 24, 21, 21, 26, 26, 28, 27, 27, 27,
    20, 24, 20, 21, 22, 21, 21, 23, 22, 22, 25, 25, 24, 24, 26, 23,
    26, 27, 26, 26, 27, 27, 27, 27, 27, 28, 27, 27, 27, 27, 27, 26,
];

/// Packed 4-bit nibble DFA entry:
/// - `bit 15`: emit symbol (`sym = bits 0..=7`)
/// - `bit 14`: EOS/error state (reject immediately)
/// - `bits 0..=11`: next binary-trie / nibble state (when `bit 15 == 0`) or `bits 8..=13` unused.
///
/// Even simpler: store `next_state: u16`, `sym: u8`, `flags: u8` (`FLAG_EMIT = 1`, `FLAG_FAIL = 2`).
#[derive(Clone, Copy, Default)]
struct HuffTrans {
    next: u16,
    sym: u8,
    flags: u8,
}

const HUFF_FLAG_EMIT: u8 = 1;
const HUFF_FLAG_FAIL: u8 = 2;

struct HuffDfa {
    /// Table indexed by `state * 16 + nibble`.
    table: Vec<HuffTrans>,
    /// Bit depth (`0..=7`) from root if `state` is an all-`1` EOS prefix, else `0xff`.
    eos_prefix_depth: Vec<u8>,
}

fn huffman_dfa() -> &'static HuffDfa {
    static DFA: OnceLock<HuffDfa> = OnceLock::new();
    DFA.get_or_init(build_huffman_dfa)
}

#[allow(clippy::too_many_lines)]
fn build_huffman_dfa() -> HuffDfa {
    // 1. Build a classic binary trie over the 256 symbols + 30-bit EOS (0x3fff_ffff).
    // Node fields: left (0), right (1), symbol (0..=255 or 256 for EOS, or u16::MAX for internal).
    #[derive(Clone, Copy)]
    struct BinNode {
        left: u16,
        right: u16,
        sym: u16,
    }
    const NONE: u16 = u16::MAX;
    let mut nodes = vec![BinNode {
        left: NONE,
        right: NONE,
        sym: NONE,
    }];
    let insert = |nodes: &mut Vec<BinNode>, code: u32, len: u8, sym: u16| {
        let mut cur = 0usize;
        for shift in (0..len).rev() {
            let bit = (code >> shift) & 1;
            let next = if bit == 0 {
                nodes[cur].left
            } else {
                nodes[cur].right
            };
            let idx = if next == NONE {
                let id = u16::try_from(nodes.len()).unwrap_or(0);
                nodes.push(BinNode {
                    left: NONE,
                    right: NONE,
                    sym: NONE,
                });
                if bit == 0 {
                    nodes[cur].left = id;
                } else {
                    nodes[cur].right = id;
                }
                id
            } else {
                next
            };
            cur = usize::from(idx);
        }
        nodes[cur].sym = sym;
    };
    for sym in 0u16..256 {
        insert(
            &mut nodes,
            ENCODE_CODES[usize::from(sym)],
            ENCODE_CODE_LENGTHS[usize::from(sym)],
            sym,
        );
    }
    // Insert 30-bit EOS symbol (all ones)
    insert(&mut nodes, 0x3fff_ffff, 30, 256);

    // Compute valid EOS padding prefix states (depth 0..=7 following bit=1 from root).
    let mut node_eos_depth = vec![u8::MAX; nodes.len()];
    let mut cur = 0usize;
    for depth in 0u8..=7 {
        node_eos_depth[cur] = depth;
        let next = nodes[cur].right;
        if next == NONE {
            break;
        }
        cur = usize::from(next);
    }

    // 2. Build 4-bit nibble DFA reachable from root (state 0).
    let mut node_to_state = vec![NONE; nodes.len()];
    let mut queue: Vec<usize> = vec![0];
    node_to_state[0] = 0;
    let mut eos_prefix_depth = vec![node_eos_depth[0]];
    let mut table = Vec::new();

    let mut q_idx = 0;
    while q_idx < queue.len() {
        let start_node = queue[q_idx];
        q_idx += 1;
        table.resize(q_idx * 16, HuffTrans::default());
        let base = (q_idx - 1) * 16;

        for nibble in 0u8..16 {
            let mut n = start_node;
            let mut emitted: Option<u8> = None;
            let mut failed = false;
            for shift in (0..4).rev() {
                let bit = (nibble >> shift) & 1;
                let next = if bit == 0 {
                    nodes[n].left
                } else {
                    nodes[n].right
                };
                if next == NONE {
                    failed = true;
                    break;
                }
                n = usize::from(next);
                let sym = nodes[n].sym;
                if sym == 256 {
                    // Explicit EOS encountered.
                    failed = true;
                    break;
                }
                if sym != NONE {
                    if emitted.is_some() {
                        // Impossible for 4 bits because min RFC 7541 code length is 5 bits.
                        failed = true;
                        break;
                    }
                    emitted = Some(u8::try_from(sym).unwrap_or(0));
                    n = 0;
                }
            }
            if failed {
                table[base + usize::from(nibble)] = HuffTrans {
                    next: 0,
                    sym: 0,
                    flags: HUFF_FLAG_FAIL,
                };
            } else {
                let dst_state = if node_to_state[n] == NONE {
                    let id = u16::try_from(queue.len()).unwrap_or(0);
                    node_to_state[n] = id;
                    queue.push(n);
                    eos_prefix_depth.push(node_eos_depth[n]);
                    id
                } else {
                    node_to_state[n]
                };
                table[base + usize::from(nibble)] = HuffTrans {
                    next: dst_state,
                    sym: emitted.unwrap_or(0),
                    flags: if emitted.is_some() { HUFF_FLAG_EMIT } else { 0 },
                };
            }
        }
    }

    HuffDfa {
        table,
        eos_prefix_depth,
    }
}

/// Decodes an RFC 7541 Appendix B / RFC 9204 Huffman-encoded byte slice into `dst`.
///
/// # Errors
///
/// Returns `Err(())` if the input contains invalid padding or the EOS symbol.
#[allow(clippy::result_unit_err)]
pub fn hpack_huffman_decode_into(src: &[u8], dst: &mut Vec<u8>) -> Result<(), ()> {
    huffman_decode_into(src, dst).map_err(|_| ())
}

fn huffman_decode_into(src: &[u8], dst: &mut Vec<u8>) -> Result<(), H2HeaderError> {
    let dfa = huffman_dfa();
    // Reserve upper bound conservatively (shortest code is 5 bits => max 8/5 expansion).
    let max_out = src.len().saturating_mul(8) / 5 + 1;
    dst.reserve(max_out);
    let mut state: usize = 0;
    for &b in src {
        let hi = dfa.table[state * 16 + usize::from(b >> 4)];
        if hi.flags & HUFF_FLAG_FAIL != 0 {
            return Err(H2HeaderError::Compression);
        }
        if hi.flags & HUFF_FLAG_EMIT != 0 {
            dst.push(hi.sym);
        }
        state = usize::from(hi.next);

        let lo = dfa.table[state * 16 + usize::from(b & 0x0f)];
        if lo.flags & HUFF_FLAG_FAIL != 0 {
            return Err(H2HeaderError::Compression);
        }
        if lo.flags & HUFF_FLAG_EMIT != 0 {
            dst.push(lo.sym);
        }
        state = usize::from(lo.next);
    }
    if dfa.eos_prefix_depth[state] == u8::MAX {
        return Err(H2HeaderError::Compression);
    }
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum H2HeaderError {
    /// HPACK wire-format / Huffman / table-size violation (`GOAWAY(COMPRESSION_ERROR)`).
    Compression,
    /// Stream-level malformed request header violation (`RST_STREAM(PROTOCOL_ERROR)`).
    ProtocolStream,
    /// Header list exceeded `SETTINGS_MAX_HEADER_LIST_SIZE`.
    ListTooLarge,
}

#[derive(Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct Span {
    pub(crate) start: u32,
    pub(crate) end: u32,
}

impl Span {
    #[inline]
    pub(crate) fn is_present(self) -> bool {
        self.end != u32::MAX
    }

    #[inline]
    pub(crate) fn absent() -> Self {
        Self {
            start: 0,
            end: u32::MAX,
        }
    }

    #[inline]
    pub(crate) fn slice(self, arena: &[u8]) -> &[u8] {
        if !self.is_present() {
            return &[];
        }
        &arena[self.start as usize..self.end as usize]
    }
}

/// Connection-reused zero-allocation decoded HTTP/2 request header block.
pub(crate) struct DecodedH2Headers {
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

impl Default for DecodedH2Headers {
    fn default() -> Self {
        Self::new()
    }
}

impl DecodedH2Headers {
    pub(crate) fn new() -> Self {
        Self {
            arena: Vec::with_capacity(512),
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

    fn push_span_pair(
        &mut self,
        name: Span,
        val: Span,
        is_trailers: bool,
        already_valid: bool,
    ) -> Result<(), H2HeaderError> {
        let name_len = (name.end - name.start) as usize;
        let val_len = (val.end - val.start) as usize;
        self.list_size = self
            .list_size
            .saturating_add(name_len)
            .saturating_add(val_len)
            .saturating_add(HPACK_ENTRY_OVERHEAD);
        if self.list_size > HPACK_MAX_HEADER_LIST_SIZE {
            return Err(H2HeaderError::ListTooLarge);
        }

        let nbytes = &self.arena[name.start as usize..name.end as usize];
        let vbytes = &self.arena[val.start as usize..val.end as usize];
        if nbytes.is_empty() || (!already_valid && !is_valid_h2_header_name(nbytes)) {
            return Err(H2HeaderError::ProtocolStream);
        }
        if !already_valid && !is_valid_h2_header_value(vbytes) {
            return Err(H2HeaderError::ProtocolStream);
        }

        if nbytes[0] == b':' {
            if is_trailers || self.saw_regular {
                return Err(H2HeaderError::ProtocolStream);
            }
            match nbytes {
                b":method" => {
                    if self.method.is_present()
                        || vbytes.is_empty()
                        || (!already_valid && !is_valid_token(vbytes))
                    {
                        return Err(H2HeaderError::ProtocolStream);
                    }
                    self.method = val;
                }
                b":scheme" => {
                    if self.scheme.is_present() || vbytes.is_empty() {
                        return Err(H2HeaderError::ProtocolStream);
                    }
                    self.scheme = val;
                }
                b":authority" => {
                    if self.authority.is_present() {
                        return Err(H2HeaderError::ProtocolStream);
                    }
                    self.authority = val;
                }
                b":path" => {
                    if self.path.is_present() || vbytes.is_empty() {
                        return Err(H2HeaderError::ProtocolStream);
                    }
                    self.path = val;
                }
                _ => return Err(H2HeaderError::ProtocolStream),
            }
            return Ok(());
        }

        self.saw_regular = true;
        match nbytes {
            b"connection" | b"keep-alive" | b"proxy-connection" | b"transfer-encoding"
            | b"upgrade" => {
                return Err(H2HeaderError::ProtocolStream);
            }
            b"te" => {
                if !vbytes.eq_ignore_ascii_case(b"trailers") {
                    return Err(H2HeaderError::ProtocolStream);
                }
            }
            b"host" => {
                if self.host.is_present() || vbytes.is_empty() {
                    return Err(H2HeaderError::ProtocolStream);
                }
                self.host = val;
            }
            b"content-length" => {
                let cl = parse_strict_u64(vbytes).ok_or(H2HeaderError::ProtocolStream)?;
                if let Some(prev) = self.content_length
                    && prev != cl
                {
                    return Err(H2HeaderError::ProtocolStream);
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

    fn validate_request(&self, is_trailers: bool) -> Result<(), H2HeaderError> {
        if is_trailers {
            return Ok(());
        }
        if !self.method.is_present() {
            return Err(H2HeaderError::ProtocolStream);
        }
        let is_connect = self.method() == b"CONNECT";
        if is_connect {
            if self.scheme.is_present() || self.path.is_present() || !self.authority.is_present() {
                return Err(H2HeaderError::ProtocolStream);
            }
            return Ok(());
        }
        if !self.scheme.is_present() || !self.path.is_present() {
            return Err(H2HeaderError::ProtocolStream);
        }
        if self.authority.is_present()
            && self.host.is_present()
            && !self
                .authority
                .slice(&self.arena)
                .eq_ignore_ascii_case(self.host.slice(&self.arena))
        {
            return Err(H2HeaderError::ProtocolStream);
        }
        Ok(())
    }
}

#[inline]
fn is_valid_h2_header_name(name: &[u8]) -> bool {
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
fn is_valid_h2_header_value(val: &[u8]) -> bool {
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

/// RFC 7541 HPACK decoder maintaining dynamic table state per HTTP/2 connection.
pub(crate) struct HpackDecoder {
    dyn_table: VecDeque<(Bytes, Bytes, bool)>,
    dyn_size: usize,
    max_size: usize,
    hard_max: usize,
    table_epoch: u64,
}

impl Default for HpackDecoder {
    fn default() -> Self {
        Self::new(HPACK_DEFAULT_TABLE_SIZE)
    }
}

impl HpackDecoder {
    pub(crate) fn new(max_size: usize) -> Self {
        Self {
            dyn_table: VecDeque::new(),
            dyn_size: 0,
            max_size,
            hard_max: max_size,
            table_epoch: 0,
        }
    }

    #[inline]
    pub(crate) fn table_epoch(&self) -> u64 {
        self.table_epoch
    }

    pub(crate) fn set_hard_max(&mut self, max: usize) {
        self.hard_max = max;
        if self.max_size > max {
            self.max_size = max;
            self.evict();
        }
    }

    fn evict(&mut self) {
        while self.dyn_size > self.max_size {
            let Some((k, v, _)) = self.dyn_table.pop_back() else {
                self.dyn_size = 0;
                break;
            };
            self.dyn_size = self
                .dyn_size
                .saturating_sub(k.len() + v.len() + HPACK_ENTRY_OVERHEAD);
            self.table_epoch = self.table_epoch.wrapping_add(1);
        }
    }

    fn insert(&mut self, name: &[u8], val: &[u8], valid: bool) {
        let entry_size = name.len() + val.len() + HPACK_ENTRY_OVERHEAD;
        self.table_epoch = self.table_epoch.wrapping_add(1);
        if entry_size > self.max_size {
            self.dyn_table.clear();
            self.dyn_size = 0;
            return;
        }
        self.dyn_size += entry_size;
        self.evict();
        self.dyn_table.push_front((
            Bytes::copy_from_slice(name),
            Bytes::copy_from_slice(val),
            valid,
        ));
    }

    fn lookup_index(&self, idx: usize) -> Option<(&[u8], &[u8], bool)> {
        if idx == 0 {
            return None;
        }
        if idx <= STATIC_TABLE.len() {
            let (k, v) = STATIC_TABLE[idx - 1];
            return Some((k, v, true));
        }
        let dyn_idx = idx - STATIC_TABLE.len() - 1;
        let (k, v, valid) = self.dyn_table.get(dyn_idx)?;
        Some((k.as_ref(), v.as_ref(), *valid))
    }

    fn lookup_name(&self, idx: usize) -> Option<&[u8]> {
        self.lookup_index(idx).map(|(k, _, _)| k)
    }

    /// Decodes an HPACK header block into `out`, validating HPACK encoding and HTTP/2 pseudo-header
    /// semantics.
    pub(crate) fn decode(
        &mut self,
        src: &[u8],
        out: &mut DecodedH2Headers,
        is_trailers: bool,
    ) -> Result<(), H2HeaderError> {
        out.clear();
        let mut pos = 0usize;
        let mut allow_table_update = true;
        let mut first_stream_err: Option<H2HeaderError> = None;

        while pos < src.len() {
            let b = src[pos];
            if b & 0x80 != 0 {
                // Indexed Header Field (RFC 7541 §6.1)
                allow_table_update = false;
                let idx = decode_int(src, &mut pos, 7)?;
                let (k, v, already_valid) =
                    self.lookup_index(idx).ok_or(H2HeaderError::Compression)?;
                let ns = push_slice(&mut out.arena, k)?;
                let vs = push_slice(&mut out.arena, v)?;
                if let Err(e) = out.push_span_pair(ns, vs, is_trailers, already_valid) {
                    if matches!(e, H2HeaderError::ListTooLarge | H2HeaderError::Compression) {
                        return Err(e);
                    }
                    first_stream_err.get_or_insert(e);
                }
            } else if b & 0x40 != 0 {
                // Literal Header Field with Incremental Indexing (RFC 7541 §6.2.1)
                allow_table_update = false;
                let name_idx = decode_int(src, &mut pos, 6)?;
                let ns = if name_idx == 0 {
                    decode_str_into(src, &mut pos, &mut out.arena)?
                } else {
                    let k = self
                        .lookup_name(name_idx)
                        .ok_or(H2HeaderError::Compression)?;
                    push_slice(&mut out.arena, k)?
                };
                let vs = decode_str_into(src, &mut pos, &mut out.arena)?;
                let res = out.push_span_pair(ns, vs, is_trailers, false);
                let valid_entry = res.is_ok();
                self.insert(ns.slice(&out.arena), vs.slice(&out.arena), valid_entry);
                if let Err(e) = res {
                    if matches!(e, H2HeaderError::ListTooLarge | H2HeaderError::Compression) {
                        return Err(e);
                    }
                    first_stream_err.get_or_insert(e);
                }
            } else if b & 0x20 != 0 {
                // Dynamic Table Size Update (RFC 7541 §6.3)
                if !allow_table_update {
                    return Err(H2HeaderError::Compression);
                }
                let new_size = decode_int(src, &mut pos, 5)?;
                if new_size > self.hard_max {
                    return Err(H2HeaderError::Compression);
                }
                self.max_size = new_size;
                self.evict();
            } else {
                // Literal without Indexing (§6.2.2) or Never Indexed (§6.2.3)
                allow_table_update = false;
                let name_idx = decode_int(src, &mut pos, 4)?;
                let ns = if name_idx == 0 {
                    decode_str_into(src, &mut pos, &mut out.arena)?
                } else {
                    let k = self
                        .lookup_name(name_idx)
                        .ok_or(H2HeaderError::Compression)?;
                    push_slice(&mut out.arena, k)?
                };
                let vs = decode_str_into(src, &mut pos, &mut out.arena)?;
                if let Err(e) = out.push_span_pair(ns, vs, is_trailers, false) {
                    if matches!(e, H2HeaderError::ListTooLarge | H2HeaderError::Compression) {
                        return Err(e);
                    }
                    first_stream_err.get_or_insert(e);
                }
            }
        }

        if let Some(err) = first_stream_err {
            return Err(err);
        }
        out.validate_request(is_trailers)
    }
}

#[inline]
fn push_slice(arena: &mut Vec<u8>, bytes: &[u8]) -> Result<Span, H2HeaderError> {
    let start = u32::try_from(arena.len()).map_err(|_| H2HeaderError::ListTooLarge)?;
    arena.extend_from_slice(bytes);
    let end = u32::try_from(arena.len()).map_err(|_| H2HeaderError::ListTooLarge)?;
    Ok(Span { start, end })
}

#[inline]
fn decode_int(src: &[u8], pos: &mut usize, prefix_bits: u8) -> Result<usize, H2HeaderError> {
    let max_prefix = (1usize << prefix_bits) - 1;
    let first = *src.get(*pos).ok_or(H2HeaderError::Compression)?;
    *pos += 1;
    let val = usize::from(first) & max_prefix;
    if val < max_prefix {
        return Ok(val);
    }
    let mut acc = val;
    let mut shift = 0u32;
    loop {
        let b = *src.get(*pos).ok_or(H2HeaderError::Compression)?;
        *pos += 1;
        if shift >= usize::BITS {
            return Err(H2HeaderError::Compression);
        }
        let add = usize::from(b & 0x7f)
            .checked_shl(shift)
            .ok_or(H2HeaderError::Compression)?;
        acc = acc.checked_add(add).ok_or(H2HeaderError::Compression)?;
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
    arena: &mut Vec<u8>,
) -> Result<Span, H2HeaderError> {
    let first = *src.get(*pos).ok_or(H2HeaderError::Compression)?;
    let is_huffman = (first & 0x80) != 0;
    let len = decode_int(src, pos, 7)?;
    let end = pos.checked_add(len).ok_or(H2HeaderError::Compression)?;
    let raw = src.get(*pos..end).ok_or(H2HeaderError::Compression)?;
    *pos = end;

    let start = u32::try_from(arena.len()).map_err(|_| H2HeaderError::ListTooLarge)?;
    if is_huffman {
        huffman_decode_into(raw, arena)?;
    } else {
        arena.extend_from_slice(raw);
    }
    let out_end = u32::try_from(arena.len()).map_err(|_| H2HeaderError::ListTooLarge)?;
    Ok(Span {
        start,
        end: out_end,
    })
}

const HPACK_ENC_MAX_ENTRIES: usize = 32;
const HPACK_ENC_MAX_BYTES: usize = 2048;

/// Bounded 32-slot FIFO HPACK response encoder (`<= 2048B` dynamic table budget).
///
/// When `peer_header_table_size >= 256` and the response is `200 OK` with a cached
/// `content-type` and zero extra headers, the entire HPACK block is just **2 bytes**: `[0x88, idx]`.
pub(crate) struct HpackEncoder {
    peer_max_table_size: usize,
    pending_table_reset: bool,
    min_seen_table_size: usize,
    epoch: u64,
    entries: [(u8, &'static [u8], u16); HPACK_ENC_MAX_ENTRIES],
    len: usize,
    used_bytes: usize,
}

impl Default for HpackEncoder {
    fn default() -> Self {
        Self::new()
    }
}

impl HpackEncoder {
    pub(crate) const fn new() -> Self {
        Self {
            peer_max_table_size: HPACK_DEFAULT_TABLE_SIZE,
            pending_table_reset: false,
            min_seen_table_size: HPACK_DEFAULT_TABLE_SIZE,
            epoch: 0,
            entries: [(0, b"", 0); HPACK_ENC_MAX_ENTRIES],
            len: 0,
            used_bytes: 0,
        }
    }

    #[inline]
    pub(crate) const fn table_epoch(&self) -> u64 {
        self.epoch
    }

    #[inline]
    const fn active_budget(&self) -> usize {
        if self.peer_max_table_size >= 256 {
            if self.peer_max_table_size < HPACK_ENC_MAX_BYTES {
                self.peer_max_table_size
            } else {
                HPACK_ENC_MAX_BYTES
            }
        } else {
            0
        }
    }

    #[inline]
    pub(crate) const fn has_pending_reset(&self) -> bool {
        self.pending_table_reset
    }

    fn evict_to(&mut self, max_bytes: usize, max_entries: usize) {
        let mut drop_count = 0usize;
        let mut used = self.used_bytes;
        let mut remaining = self.len;
        while drop_count < self.len && (used > max_bytes || remaining > max_entries) {
            used = used.saturating_sub(usize::from(self.entries[drop_count].2));
            remaining -= 1;
            drop_count += 1;
        }
        if drop_count > 0 {
            self.entries.copy_within(drop_count..self.len, 0);
            self.len = remaining;
            self.used_bytes = used;
            self.epoch = self.epoch.wrapping_add(1);
        }
    }

    pub(crate) fn set_peer_table_size(&mut self, size: usize) {
        if size < self.peer_max_table_size {
            if !self.pending_table_reset || size < self.min_seen_table_size {
                self.min_seen_table_size = size;
            }
            self.pending_table_reset = true;
            if size < 256 {
                if self.len > 0 {
                    self.epoch = self.epoch.wrapping_add(1);
                }
                self.len = 0;
                self.used_bytes = 0;
            } else {
                self.evict_to(size.min(HPACK_ENC_MAX_BYTES), HPACK_ENC_MAX_ENTRIES);
            }
        }
        self.peer_max_table_size = size;
    }

    #[inline]
    pub(crate) fn emit_pending_reset(&mut self, dst: &mut Vec<u8>) {
        if self.pending_table_reset {
            self.pending_table_reset = false;
            let min_sz = self.min_seen_table_size.min(HPACK_DEFAULT_TABLE_SIZE);
            let final_sz = self.peer_max_table_size.min(HPACK_DEFAULT_TABLE_SIZE);
            if min_sz < 256 {
                if self.len > 0 {
                    self.epoch = self.epoch.wrapping_add(1);
                }
                self.len = 0;
                self.used_bytes = 0;
                dst.push(0x20); // table size = 0
            } else {
                self.evict_to(min_sz.min(HPACK_ENC_MAX_BYTES), HPACK_ENC_MAX_ENTRIES);
                encode_int(dst, min_sz, 5, 0x20);
            }
            if final_sz > min_sz {
                encode_int(dst, final_sz, 5, 0x20);
            }
            self.min_seen_table_size = self.peer_max_table_size;
        }
    }

    #[inline]
    pub(crate) fn try_lookup_indexed_byte(&self, name_idx: u8, val: &[u8]) -> Option<u8> {
        let mut i = self.len;
        while i > 0 {
            i -= 1;
            let (entry_name, entry_val, _) = self.entries[i];
            if entry_name == name_idx && entry_val == val {
                let dyn_idx = 62 + (self.len - 1 - i);
                return u8::try_from(dyn_idx).ok().map(|idx| 0x80 | idx);
            }
        }
        None
    }

    /// Encodes `:status` using static indices when available, falling back to literal.
    #[inline]
    pub(crate) fn encode_status(dst: &mut Vec<u8>, status: u16) {
        let idx = match status {
            200 => 8,
            204 => 9,
            206 => 10,
            304 => 11,
            400 => 12,
            404 => 13,
            500 => 14,
            _ => 0,
        };
        if idx != 0 {
            dst.push(0x80 | idx);
        } else {
            dst.push(0x08); // literal without indexing, name idx 8 (:status)
            let mut buf = [0u8; 3];
            buf[0] = b'0' + u8::try_from((status / 100) % 10).unwrap_or(0);
            buf[1] = b'0' + u8::try_from((status / 10) % 10).unwrap_or(0);
            buf[2] = b'0' + u8::try_from(status % 10).unwrap_or(0);
            encode_literal_str(dst, &buf);
        }
    }

    /// Encodes a static-name header with a `'static` value using the 16-slot dynamic table.
    #[inline]
    pub(crate) fn encode_indexed_static_header(
        &mut self,
        dst: &mut Vec<u8>,
        name_idx: u8,
        val: &'static [u8],
    ) {
        if let Some(byte) = self.try_lookup_indexed_byte(name_idx, val) {
            dst.push(byte);
            return;
        }
        let budget = self.active_budget();
        if let Some((name_bytes, _)) = STATIC_TABLE.get(usize::from(name_idx).saturating_sub(1)) {
            let entry_size = name_bytes.len() + val.len() + HPACK_ENTRY_OVERHEAD;
            if budget >= entry_size
                && let Ok(entry_sz_u16) = u16::try_from(entry_size)
            {
                self.evict_to(budget - entry_size, HPACK_ENC_MAX_ENTRIES - 1);
                self.entries[self.len] = (name_idx, val, entry_sz_u16);
                self.len += 1;
                self.used_bytes += entry_size;
                self.epoch = self.epoch.wrapping_add(1);
                if name_idx < 63 {
                    dst.push(0x40 | name_idx);
                } else {
                    encode_int(dst, usize::from(name_idx), 6, 0x40);
                }
                encode_literal_str(dst, val);
                return;
            }
        }
        Self::encode_static_name_header(dst, name_idx, val);
    }

    /// Encodes `content-type` using the 16-slot dynamic table when possible.
    #[inline]
    pub(crate) fn encode_content_type_static(&mut self, dst: &mut Vec<u8>, ct: &'static [u8]) {
        self.encode_indexed_static_header(dst, 31, ct);
    }

    /// Encodes `content-type` for arbitrary borrowed bytes (when not known `'static`).
    #[inline]
    pub(crate) fn encode_content_type_bytes(&mut self, dst: &mut Vec<u8>, ct: &[u8]) {
        if let Some(byte) = self.try_lookup_indexed_byte(31, ct) {
            dst.push(byte);
            return;
        }
        dst.push(0x0f);
        dst.push(31 - 15);
        encode_literal_str(dst, ct);
    }

    /// Encodes a literal header without indexing using a static name index (`1..=61`).
    #[inline]
    pub(crate) fn encode_static_name_header(dst: &mut Vec<u8>, name_idx: u8, val: &[u8]) {
        if name_idx < 15 {
            dst.push(name_idx);
        } else {
            dst.push(0x0f);
            encode_int_cont(dst, usize::from(name_idx) - 15);
        }
        encode_literal_str(dst, val);
    }

    /// Encodes a literal header without indexing with both name and value literal.
    #[inline]
    pub(crate) fn encode_literal_header(dst: &mut Vec<u8>, name: &[u8], val: &[u8]) {
        dst.push(0x00);
        encode_literal_str(dst, name);
        encode_literal_str(dst, val);
    }
}

#[inline]
fn encode_int(dst: &mut Vec<u8>, value: usize, prefix_bits: u8, prefix_mask: u8) {
    let max_prefix = (1usize << prefix_bits) - 1;
    if value < max_prefix {
        dst.push(prefix_mask | u8::try_from(value).unwrap_or(0));
        return;
    }
    dst.push(prefix_mask | u8::try_from(max_prefix).unwrap_or(0));
    encode_int_cont(dst, value - max_prefix);
}

#[inline]
fn encode_int_cont(dst: &mut Vec<u8>, mut value: usize) {
    while value >= 128 {
        dst.push(u8::try_from((value & 0x7f) | 0x80).unwrap_or(0));
        value >>= 7;
    }
    dst.push(u8::try_from(value).unwrap_or(0));
}

#[inline]
fn encode_literal_str(dst: &mut Vec<u8>, val: &[u8]) {
    encode_int(dst, val.len(), 7, 0x00);
    dst.extend_from_slice(val);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc7541_huffman_example_and_eos_rejection() {
        let mut out = Vec::new();
        huffman_decode_into(
            &[
                0xf1, 0xe3, 0xc2, 0xe5, 0xf2, 0x3a, 0x6b, 0xa0, 0xab, 0x90, 0xf4, 0xff,
            ],
            &mut out,
        )
        .unwrap();
        assert_eq!(out, b"www.example.com");

        // Invalid padding (zero bit in tail) must fail with Compression error.
        let mut bad = Vec::new();
        assert_eq!(
            huffman_decode_into(&[0x00], &mut bad),
            Err(H2HeaderError::Compression)
        );
        // 30-bit EOS symbol (all ones, 4 bytes) must fail with Compression error.
        bad.clear();
        assert_eq!(
            huffman_decode_into(&[0xff, 0xff, 0xff, 0xff], &mut bad),
            Err(H2HeaderError::Compression)
        );
    }

    #[test]
    fn rfc7541_c3_indexed_and_incremental_request() {
        let mut dec = HpackDecoder::default();
        let mut hdrs = DecodedH2Headers::new();
        // :method: GET (0x82), :scheme: http (0x86), :path: / (0x84),
        // literal incremental :authority (0x41) huffman "www.example.com"
        let block = [
            0x82, 0x86, 0x84, 0x41, 0x8c, 0xf1, 0xe3, 0xc2, 0xe5, 0xf2, 0x3a, 0x6b, 0xa0, 0xab,
            0x90, 0xf4, 0xff,
        ];
        dec.decode(&block, &mut hdrs, false).unwrap();
        assert_eq!(hdrs.method(), b"GET");
        assert_eq!(hdrs.path(), b"/");
        assert_eq!(hdrs.authority(), b"www.example.com");

        // Second request reusing dynamic index 62 (0xbe) for :authority
        let block2 = [0x82, 0x86, 0x84, 0xbe];
        dec.decode(&block2, &mut hdrs, false).unwrap();
        assert_eq!(hdrs.authority(), b"www.example.com");
    }

    #[test]
    fn rejects_invalid_pseudo_headers_and_uppercase_names() {
        let mut dec = HpackDecoder::default();
        let mut hdrs = DecodedH2Headers::new();
        // Missing :scheme
        assert_eq!(
            dec.decode(&[0x82, 0x84], &mut hdrs, false),
            Err(H2HeaderError::ProtocolStream)
        );
        // Uppercase header name "Host"
        let bad_name = [
            0x82, 0x86, 0x84, 0x00, 0x04, b'H', b'o', b's', b't', 0x01, b'a',
        ];
        assert_eq!(
            dec.decode(&bad_name, &mut hdrs, false),
            Err(H2HeaderError::ProtocolStream)
        );
        // Dynamic table size update after header field must be Compression error
        let bad_upd = [0x82, 0x86, 0x84, 0x20];
        assert_eq!(
            dec.decode(&bad_upd, &mut hdrs, false),
            Err(H2HeaderError::Compression)
        );
        // Forbidden connection header
        let conn_hdr = [
            0x82, 0x86, 0x84, 0x00, 0x0a, b'c', b'o', b'n', b'n', b'e', b'c', b't', b'i', b'o',
            b'n', 0x05, b'c', b'l', b'o', b's', b'e',
        ];
        assert_eq!(
            dec.decode(&conn_hdr, &mut hdrs, false),
            Err(H2HeaderError::ProtocolStream)
        );
    }

    #[test]
    fn encoder_caches_content_type_into_two_bytes() {
        let mut enc = HpackEncoder::new();
        let mut out = Vec::new();
        HpackEncoder::encode_status(&mut out, 200);
        enc.encode_content_type_static(&mut out, b"text/plain");
        let first_len = out.len();
        assert!(first_len > 2);

        out.clear();
        HpackEncoder::encode_status(&mut out, 200);
        enc.encode_content_type_static(&mut out, b"text/plain");
        assert_eq!(out, &[0x88, 0xbe]);
    }

    #[test]
    fn encoder_multi_mime_static_table_roundtrips_with_decoder() {
        let mut enc = HpackEncoder::new();
        let mut dec = HpackDecoder::default();
        let mut block = Vec::new();
        let mut decoded = DecodedH2Headers::new();

        let mimes: [&'static [u8]; 5] = [
            b"text/css",
            b"application/javascript",
            b"text/html",
            b"image/png",
            b"application/json",
        ];
        for round in 0..20usize {
            let ct = mimes[round % mimes.len()];
            block.clear();
            enc.emit_pending_reset(&mut block);
            HpackEncoder::encode_status(&mut block, 200);
            enc.encode_content_type_static(&mut block, ct);
            enc.encode_indexed_static_header(&mut block, 18, b"bytes");
            if round % 2 == 0 {
                enc.encode_indexed_static_header(&mut block, 26, b"br");
            } else {
                enc.encode_indexed_static_header(&mut block, 26, b"gzip");
            }
            enc.encode_indexed_static_header(&mut block, 59, b"Accept-Encoding");
            // After warm-up (round >= 6), every header is a 1-byte dynamic index!
            if round >= 6 {
                assert_eq!(block.len(), 5, "round {round} should encode in 5 bytes");
            }
            // Strip leading `:status: 200` (0x88) before passing into request-strict decoder.
            assert_eq!(block[0], 0x88);
            dec.decode(&block[1..], &mut decoded, true).unwrap();
            assert_eq!(decoded.headers.len(), 4);
            assert_eq!(decoded.headers[0].0.slice(&decoded.arena), b"content-type");
            assert_eq!(decoded.headers[0].1.slice(&decoded.arena), ct);
            assert_eq!(decoded.headers[1].0.slice(&decoded.arena), b"accept-ranges");
            assert_eq!(decoded.headers[1].1.slice(&decoded.arena), b"bytes");
            assert_eq!(
                decoded.headers[2].0.slice(&decoded.arena),
                b"content-encoding"
            );
            assert_eq!(
                decoded.headers[2].1.slice(&decoded.arena),
                if round % 2 == 0 {
                    &b"br"[..]
                } else {
                    &b"gzip"[..]
                }
            );
            assert_eq!(decoded.headers[3].0.slice(&decoded.arena), b"vary");
            assert_eq!(
                decoded.headers[3].1.slice(&decoded.arena),
                b"Accept-Encoding"
            );
        }

        // Dynamic table resize 4096 -> 0 -> 4096 must stay synchronized.
        enc.set_peer_table_size(0);
        enc.set_peer_table_size(4096);
        block.clear();
        enc.emit_pending_reset(&mut block);
        let status_pos = block.len();
        HpackEncoder::encode_status(&mut block, 200);
        assert_eq!(block[status_pos], 0x88);
        block.remove(status_pos);
        enc.encode_content_type_static(&mut block, b"text/css");
        dec.decode(&block, &mut decoded, true).unwrap();
        assert_eq!(decoded.headers[0].1.slice(&decoded.arena), b"text/css");

        // Next request should reuse newly inserted dynamic index 62.
        block.clear();
        enc.emit_pending_reset(&mut block);
        HpackEncoder::encode_status(&mut block, 200);
        enc.encode_content_type_static(&mut block, b"text/css");
        assert_eq!(block, &[0x88, 0xbe]);
        dec.decode(&block[1..], &mut decoded, true).unwrap();
        assert_eq!(decoded.headers[0].1.slice(&decoded.arena), b"text/css");
    }
}
