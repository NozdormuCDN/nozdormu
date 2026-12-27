//! Pure-safe-Rust, non-destructive TLS `ClientHello` peeker extracting SNI and ALPN.
//!
//! Handles fragmented handshake records up to `max_bytes` (default `16 KiB`) under an explicit
//! timeout to resist Slowloris probes without touching `rustls` state.

use std::time::Duration;

use bytes::BytesMut;
use tokio::io::{AsyncRead, AsyncReadExt as _};

use crate::error::L4Error;

/// Default maximum bytes buffered while peeking a TLS `ClientHello`.
pub const DEFAULT_CLIENT_HELLO_MAX_BYTES: usize = 16 * 1024;
/// Default timeout for peeking a TLS `ClientHello`.
pub const DEFAULT_CLIENT_HELLO_TIMEOUT: Duration = Duration::from_secs(5);

const CONTENT_TYPE_HANDSHAKE: u8 = 0x16;
const HANDSHAKE_TYPE_CLIENT_HELLO: u8 = 0x01;
const EXT_SERVER_NAME: u16 = 0x0000;
const EXT_ALPN: u16 = 0x0010;

/// Result of non-destructively peeking the opening bytes of a TCP stream.
#[derive(Debug, Clone)]
pub struct PeekedClientHello {
    /// All raw bytes consumed from the underlying stream (pass directly to [`PrefixedIo`](crate::PrefixedIo)).
    pub raw_bytes: BytesMut,
    /// Whether the opening record is a TLS handshake record (`0x16`).
    pub is_tls_handshake: bool,
    /// Normalized lowercase SNI hostname, if present.
    pub sni: Option<String>,
    /// Offered ALPN protocol identifiers, if present.
    pub alpn: Vec<Vec<u8>>,
}

impl PeekedClientHello {
    /// Returns `true` when the client offered exclusively `acme-tls/1` ALPN.
    #[must_use]
    pub fn is_only_acme_tls_alpn(&self) -> bool {
        self.alpn.len() == 1 && self.alpn[0].as_slice() == lers::proto::ACME_TLS_ALPN_PROTOCOL
    }
}

/// Peeks a TLS `ClientHello` (including fragmented handshake records) from `stream`.
///
/// If the first byte is not `0x16` (TLS handshake), returns immediately with
/// `is_tls_handshake = false` and all read bytes preserved inside `raw_bytes`.
///
/// # Errors
///
/// Returns [`L4Error::ClientHello`] on oversized/malformed TLS records, [`L4Error::Timeout`] on
/// read timeout, or [`L4Error::Io`] on underlying read errors.
pub async fn peek_client_hello<S>(
    stream: &mut S,
    max_bytes: usize,
    timeout: Duration,
) -> Result<PeekedClientHello, L4Error>
where
    S: AsyncRead + Unpin,
{
    tokio::time::timeout(timeout, peek_inner(stream, max_bytes))
        .await
        .map_err(|_| L4Error::Timeout)?
}

async fn peek_inner<S: AsyncRead + Unpin>(
    stream: &mut S,
    max_bytes: usize,
) -> Result<PeekedClientHello, L4Error> {
    let mut raw = BytesMut::with_capacity(512);
    let mut handshake_buf = Vec::with_capacity(512);
    let mut expected_handshake_len: Option<usize> = None;

    loop {
        if raw.len() >= max_bytes {
            return Err(L4Error::ClientHello(format!(
                "ClientHello exceeded {max_bytes} bytes"
            )));
        }

        // Read 5-byte TLS record header.
        let mut hdr = [0u8; 5];
        let mut got = 0usize;
        while got < 5 {
            let n = stream.read(&mut hdr[got..]).await?;
            if n == 0 {
                if raw.is_empty() && got == 0 {
                    return Err(L4Error::ClientHello("EOF before ClientHello".to_owned()));
                }
                raw.extend_from_slice(&hdr[..got]);
                return Ok(PeekedClientHello {
                    raw_bytes: raw,
                    is_tls_handshake: false,
                    sni: None,
                    alpn: Vec::new(),
                });
            }
            if raw.is_empty() && got == 0 && hdr[0] != CONTENT_TYPE_HANDSHAKE {
                raw.extend_from_slice(&hdr[..n]);
                return Ok(PeekedClientHello {
                    raw_bytes: raw,
                    is_tls_handshake: false,
                    sni: None,
                    alpn: Vec::new(),
                });
            }
            got += n;
        }

        if hdr[0] != CONTENT_TYPE_HANDSHAKE {
            raw.extend_from_slice(&hdr);
            return Err(L4Error::ClientHello(format!(
                "unexpected TLS record content type 0x{:02x}",
                hdr[0]
            )));
        }

        let record_len = usize::from(u16::from_be_bytes([hdr[3], hdr[4]]));
        if raw.len().saturating_add(5).saturating_add(record_len) > max_bytes {
            return Err(L4Error::ClientHello(format!(
                "TLS record length {record_len} exceeds max peek budget {max_bytes}"
            )));
        }

        raw.extend_from_slice(&hdr);
        let start_payload = raw.len();
        raw.resize(start_payload + record_len, 0);
        stream.read_exact(&mut raw[start_payload..]).await?;
        handshake_buf.extend_from_slice(&raw[start_payload..]);

        if handshake_buf.len() >= 4 {
            if handshake_buf[0] != HANDSHAKE_TYPE_CLIENT_HELLO {
                return Err(L4Error::ClientHello(format!(
                    "expected ClientHello handshake (0x01), got 0x{:02x}",
                    handshake_buf[0]
                )));
            }
            let body_len = (usize::from(handshake_buf[1]) << 16)
                | (usize::from(handshake_buf[2]) << 8)
                | usize::from(handshake_buf[3]);
            expected_handshake_len = Some(4 + body_len);
        }

        if let Some(total) = expected_handshake_len
            && handshake_buf.len() >= total
        {
            let (sni, alpn) = parse_client_hello_extensions(&handshake_buf[4..total]);
            return Ok(PeekedClientHello {
                raw_bytes: raw,
                is_tls_handshake: true,
                sni,
                alpn,
            });
        }
    }
}

fn parse_client_hello_extensions(body: &[u8]) -> (Option<String>, Vec<Vec<u8>>) {
    // legacy_version (2) + random (32) = 34 bytes
    let mut pos = 34usize;
    if body.len() <= pos {
        return (None, Vec::new());
    }
    // session_id (1-byte length)
    let sid_len = usize::from(body[pos]);
    pos = pos.saturating_add(1).saturating_add(sid_len);
    // cipher_suites (2-byte length)
    if body.len() < pos + 2 {
        return (None, Vec::new());
    }
    let cs_len = usize::from(u16::from_be_bytes([body[pos], body[pos + 1]]));
    pos = pos.saturating_add(2).saturating_add(cs_len);
    // compression_methods (1-byte length)
    if body.len() <= pos {
        return (None, Vec::new());
    }
    let comp_len = usize::from(body[pos]);
    pos = pos.saturating_add(1).saturating_add(comp_len);
    // extensions total length (2 bytes)
    if body.len() < pos + 2 {
        return (None, Vec::new());
    }
    let ext_total = usize::from(u16::from_be_bytes([body[pos], body[pos + 1]]));
    pos += 2;
    let ext_end = pos.saturating_add(ext_total).min(body.len());

    let mut sni = None;
    let mut alpn = Vec::new();
    while pos + 4 <= ext_end {
        let ext_type = u16::from_be_bytes([body[pos], body[pos + 1]]);
        let ext_len = usize::from(u16::from_be_bytes([body[pos + 2], body[pos + 3]]));
        pos += 4;
        if pos + ext_len > ext_end {
            break;
        }
        let ext_data = &body[pos..pos + ext_len];
        match ext_type {
            EXT_SERVER_NAME => {
                sni = parse_sni_extension(ext_data);
            }
            EXT_ALPN => {
                alpn = parse_alpn_extension(ext_data);
            }
            _ => {}
        }
        pos += ext_len;
    }

    (sni, alpn)
}

fn parse_sni_extension(data: &[u8]) -> Option<String> {
    if data.len() < 2 {
        return None;
    }
    let list_len = usize::from(u16::from_be_bytes([data[0], data[1]]));
    let end = 2usize.saturating_add(list_len).min(data.len());
    let mut pos = 2usize;
    while pos + 3 <= end {
        let name_type = data[pos];
        let name_len = usize::from(u16::from_be_bytes([data[pos + 1], data[pos + 2]]));
        pos += 3;
        if pos + name_len > end {
            return None;
        }
        if name_type == 0x00
            && let Ok(host) = std::str::from_utf8(&data[pos..pos + name_len])
        {
            let trimmed = host.trim().strip_suffix('.').unwrap_or_else(|| host.trim());
            if !trimmed.is_empty() {
                return Some(trimmed.to_ascii_lowercase());
            }
        }
        pos += name_len;
    }
    None
}

fn parse_alpn_extension(data: &[u8]) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    if data.len() < 2 {
        return out;
    }
    let list_len = usize::from(u16::from_be_bytes([data[0], data[1]]));
    let end = 2usize.saturating_add(list_len).min(data.len());
    let mut pos = 2usize;
    while pos < end {
        let proto_len = usize::from(data[pos]);
        pos += 1;
        if proto_len == 0 || pos + proto_len > end {
            break;
        }
        out.push(data[pos..pos + proto_len].to_vec());
        pos += proto_len;
    }
    out
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use super::*;

    fn build_client_hello_body(sni: &str, alpn: &[&[u8]]) -> Vec<u8> {
        let mut exts = Vec::new();
        // SNI extension
        let mut sni_entry = Vec::new();
        sni_entry.push(0x00);
        sni_entry.extend_from_slice(&u16::try_from(sni.len()).expect("len").to_be_bytes());
        sni_entry.extend_from_slice(sni.as_bytes());
        let mut sni_ext = Vec::new();
        sni_ext.extend_from_slice(&u16::try_from(sni_entry.len()).expect("len").to_be_bytes());
        sni_ext.extend_from_slice(&sni_entry);
        exts.extend_from_slice(&EXT_SERVER_NAME.to_be_bytes());
        exts.extend_from_slice(&u16::try_from(sni_ext.len()).expect("len").to_be_bytes());
        exts.extend_from_slice(&sni_ext);

        // ALPN extension
        if !alpn.is_empty() {
            let mut alpn_list = Vec::new();
            for p in alpn {
                alpn_list.push(u8::try_from(p.len()).expect("plen"));
                alpn_list.extend_from_slice(p);
            }
            let mut alpn_ext = Vec::new();
            alpn_ext.extend_from_slice(&u16::try_from(alpn_list.len()).expect("len").to_be_bytes());
            alpn_ext.extend_from_slice(&alpn_list);
            exts.extend_from_slice(&EXT_ALPN.to_be_bytes());
            exts.extend_from_slice(&u16::try_from(alpn_ext.len()).expect("len").to_be_bytes());
            exts.extend_from_slice(&alpn_ext);
        }

        let mut body = Vec::new();
        body.extend_from_slice(&[0x03, 0x03]); // TLS 1.2 legacy version
        body.extend_from_slice(&[0xAA; 32]); // random
        body.push(0); // session id len
        body.extend_from_slice(&2u16.to_be_bytes()); // cipher suites len
        body.extend_from_slice(&[0x13, 0x01]); // TLS_AES_128_GCM_SHA256
        body.push(1); // compression len
        body.push(0); // null compression
        body.extend_from_slice(&u16::try_from(exts.len()).expect("elen").to_be_bytes());
        body.extend_from_slice(&exts);

        let mut hs = Vec::new();
        hs.push(HANDSHAKE_TYPE_CLIENT_HELLO);
        let bl = body.len();
        hs.push(u8::try_from((bl >> 16) & 0xFF).expect("b"));
        hs.push(u8::try_from((bl >> 8) & 0xFF).expect("b"));
        hs.push(u8::try_from(bl & 0xFF).expect("b"));
        hs.extend_from_slice(&body);
        hs
    }

    fn wrap_record(payload: &[u8]) -> Vec<u8> {
        let mut rec = vec![CONTENT_TYPE_HANDSHAKE, 0x03, 0x01];
        rec.extend_from_slice(&u16::try_from(payload.len()).expect("rlen").to_be_bytes());
        rec.extend_from_slice(payload);
        rec
    }

    #[tokio::test]
    async fn peeks_fragmented_client_hello_and_preserves_raw_bytes() {
        let hs = build_client_hello_body("App.Example.COM.", &[b"h2", b"http/1.1"]);
        let mid = hs.len() / 2;
        let mut wire = wrap_record(&hs[..mid]);
        wire.extend_from_slice(&wrap_record(&hs[mid..]));

        let mut cur = Cursor::new(wire.clone());
        let peeked = peek_client_hello(
            &mut cur,
            DEFAULT_CLIENT_HELLO_MAX_BYTES,
            Duration::from_secs(1),
        )
        .await
        .expect("peek fragmented");
        assert!(peeked.is_tls_handshake);
        assert_eq!(peeked.sni.as_deref(), Some("app.example.com"));
        assert_eq!(peeked.alpn, vec![b"h2".to_vec(), b"http/1.1".to_vec()]);
        assert_eq!(peeked.raw_bytes.as_ref(), wire.as_slice());
    }

    #[tokio::test]
    async fn detects_acme_tls_alpn_and_non_tls_and_oversize() {
        let hs = build_client_hello_body("acme.local", &[b"acme-tls/1"]);
        let mut cur = Cursor::new(wrap_record(&hs));
        let peeked = peek_client_hello(
            &mut cur,
            DEFAULT_CLIENT_HELLO_MAX_BYTES,
            Duration::from_secs(1),
        )
        .await
        .expect("acme peek");
        assert!(peeked.is_only_acme_tls_alpn());

        let mut http = Cursor::new(b"GET / HTTP/1.1\r\n");
        let non_tls = peek_client_hello(&mut http, 1024, Duration::from_secs(1))
            .await
            .expect("non-tls");
        assert!(!non_tls.is_tls_handshake);
        assert!(!non_tls.raw_bytes.is_empty());

        let mut big = Cursor::new(wrap_record(&hs));
        assert!(
            peek_client_hello(&mut big, 16, Duration::from_secs(1))
                .await
                .is_err()
        );
    }
}
