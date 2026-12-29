//! `Accept-Encoding` canonicalization (`br` > `gzip` > `identity`).

use http::HeaderMap;
use http::header::{ACCEPT_ENCODING, HeaderValue};
use nozdormu_proto::CompressionConfig;

/// Canonical content encoding selected from client `Accept-Encoding` preferences.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CanonicalEncoding {
    /// Brotli (`br`).
    Br,
    /// Gzip (`gzip`).
    Gzip,
    /// Uncompressed (`identity`).
    Identity,
}

impl CanonicalEncoding {
    /// Returns the canonical HTTP header token (`"br"`, `"gzip"`, or `"identity"`).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Br => "br",
            Self::Gzip => "gzip",
            Self::Identity => "identity",
        }
    }

    /// Returns a static [`HeaderValue`] for this canonical encoding.
    #[must_use]
    pub const fn as_header_value(self) -> HeaderValue {
        match self {
            Self::Br => HeaderValue::from_static("br"),
            Self::Gzip => HeaderValue::from_static("gzip"),
            Self::Identity => HeaderValue::from_static("identity"),
        }
    }
}

/// Parsed client encoding capabilities (`br` and `gzip` quality weights).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct AcceptedEncodings {
    /// True if client accepts `br` (and `q > 0`).
    pub br: bool,
    /// True if client accepts `gzip` (and `q > 0`).
    pub gzip: bool,
    /// Quality weight (`0..=1000`) for `br`.
    pub br_q: u16,
    /// Quality weight (`0..=1000`) for `gzip`.
    pub gzip_q: u16,
}

impl AcceptedEncodings {
    /// Canonical single encoding prioritizing highest `q`, breaking ties with `br` > `gzip` > `identity`.
    #[must_use]
    pub fn canonical(self) -> CanonicalEncoding {
        match (self.br, self.gzip) {
            (true, true) => {
                if self.gzip_q > self.br_q {
                    CanonicalEncoding::Gzip
                } else {
                    CanonicalEncoding::Br
                }
            }
            (true, false) => CanonicalEncoding::Br,
            (false, true) => CanonicalEncoding::Gzip,
            (false, false) => CanonicalEncoding::Identity,
        }
    }

    /// Picks the best encoding enabled by `cfg` (`br` > `gzip` > `identity`).
    #[must_use]
    pub fn negotiate_for_config(self, cfg: &CompressionConfig) -> CanonicalEncoding {
        let allow_br = cfg.brotli && self.br;
        let allow_gzip = cfg.gzip && self.gzip;
        match (allow_br, allow_gzip) {
            (true, true) => {
                if self.gzip_q > self.br_q {
                    CanonicalEncoding::Gzip
                } else {
                    CanonicalEncoding::Br
                }
            }
            (true, false) => CanonicalEncoding::Br,
            (false, true) => CanonicalEncoding::Gzip,
            (false, false) => CanonicalEncoding::Identity,
        }
    }
}

/// Maximum comma-separated `Accept-Encoding` items parsed per header value to bound CPU cost.
const MAX_ACCEPT_ENCODING_ITEMS: usize = 32;

/// Parses a raw `Accept-Encoding` header value string into [`AcceptedEncodings`].
#[inline]
#[must_use]
pub fn parse_accept_encoding_str(raw: &str) -> AcceptedEncodings {
    let mut acc = AcceptedEncodings::default();
    let mut br_q: Option<u16> = None;
    let mut gzip_q: Option<u16> = None;
    let mut star_q: Option<u16> = None;
    accumulate_accept_encoding(raw, &mut br_q, &mut gzip_q, &mut star_q);
    finalize_accept_encoding(br_q, gzip_q, star_q, &mut acc);
    acc
}

/// Parses one or more `Accept-Encoding` header values into [`AcceptedEncodings`].
#[must_use]
pub fn parse_accept_encoding(headers: &HeaderMap) -> AcceptedEncodings {
    let mut acc = AcceptedEncodings::default();
    let mut br_q: Option<u16> = None;
    let mut gzip_q: Option<u16> = None;
    let mut star_q: Option<u16> = None;

    for val in headers.get_all(ACCEPT_ENCODING).iter().take(8) {
        let Ok(raw) = val.to_str() else {
            continue;
        };
        accumulate_accept_encoding(raw, &mut br_q, &mut gzip_q, &mut star_q);
    }

    finalize_accept_encoding(br_q, gzip_q, star_q, &mut acc);
    acc
}

fn accumulate_accept_encoding(
    raw: &str,
    br_q: &mut Option<u16>,
    gzip_q: &mut Option<u16>,
    star_q: &mut Option<u16>,
) {
    for item in raw.split(',').take(MAX_ACCEPT_ENCODING_ITEMS) {
        let trimmed = item.trim();
        if trimmed.is_empty() {
            continue;
        }
        let mut parts = trimmed.split(';');
        let token = parts.next().unwrap_or_default().trim();
        let mut q: u16 = 1000;
        for param in parts.take(4) {
            if let Some((k, v)) = param.split_once('=')
                && k.trim().eq_ignore_ascii_case("q")
                && let Some(parsed) = parse_qvalue(v.trim())
            {
                q = parsed;
            }
        }
        if token.eq_ignore_ascii_case("br") {
            *br_q = Some(br_q.map_or(q, |prev| prev.max(q)));
        } else if token.eq_ignore_ascii_case("gzip") || token.eq_ignore_ascii_case("x-gzip") {
            *gzip_q = Some(gzip_q.map_or(q, |prev| prev.max(q)));
        } else if token == "*" {
            *star_q = Some(star_q.map_or(q, |prev| prev.max(q)));
        }
    }
}

fn finalize_accept_encoding(
    br_q: Option<u16>,
    gzip_q: Option<u16>,
    star_q: Option<u16>,
    out: &mut AcceptedEncodings,
) {
    let eff_br = br_q.or(star_q).unwrap_or(0);
    let eff_gzip = gzip_q.or(star_q).unwrap_or(0);
    out.br = eff_br > 0;
    out.gzip = eff_gzip > 0;
    out.br_q = eff_br;
    out.gzip_q = eff_gzip;
}

/// Canonicalizes a raw `Accept-Encoding` header string (`br` > `gzip` > `identity`).
#[must_use]
pub fn canonicalize_accept_encoding_str(raw: &str) -> CanonicalEncoding {
    parse_accept_encoding_str(raw).canonical()
}

/// Inspects `headers` for `Accept-Encoding`, returns the parsed [`AcceptedEncodings`], and
/// normalizes an existing `Accept-Encoding` header to its canonical single token (`br` / `gzip` /
/// `identity`) so cache `Vary: Accept-Encoding` keys remain compact.
pub fn canonicalize_request_accept_encoding(headers: &mut HeaderMap) -> AcceptedEncodings {
    if !headers.contains_key(ACCEPT_ENCODING) {
        return AcceptedEncodings::default();
    }
    let parsed = parse_accept_encoding(headers);
    headers.insert(ACCEPT_ENCODING, parsed.canonical().as_header_value());
    parsed
}

fn parse_qvalue(s: &str) -> Option<u16> {
    let f: f32 = s.parse().ok()?;
    if !f.is_finite() || f < 0.0 || f > 1.0 {
        return None;
    }
    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    Some((f * 1000.0).round() as u16)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_accept_encoding_with_priority_and_qvalues() {
        assert_eq!(
            canonicalize_accept_encoding_str("gzip, deflate, br"),
            CanonicalEncoding::Br
        );
        assert_eq!(
            canonicalize_accept_encoding_str("deflate, gzip"),
            CanonicalEncoding::Gzip
        );
        assert_eq!(
            canonicalize_accept_encoding_str("br;q=0, gzip;q=0.8"),
            CanonicalEncoding::Gzip
        );
        assert_eq!(
            canonicalize_accept_encoding_str("gzip;q=1.0, br;q=0.5"),
            CanonicalEncoding::Gzip
        );
        assert_eq!(
            canonicalize_accept_encoding_str("deflate, identity"),
            CanonicalEncoding::Identity
        );
        assert_eq!(
            canonicalize_accept_encoding_str("*;q=0.5"),
            CanonicalEncoding::Br
        );
    }

    #[test]
    fn mutates_header_only_when_present() {
        let mut h = HeaderMap::new();
        let parsed_empty = canonicalize_request_accept_encoding(&mut h);
        assert_eq!(parsed_empty.canonical(), CanonicalEncoding::Identity);
        assert!(!h.contains_key(ACCEPT_ENCODING));

        h.insert(
            ACCEPT_ENCODING,
            HeaderValue::from_static("gzip, deflate, br, zstd"),
        );
        let parsed = canonicalize_request_accept_encoding(&mut h);
        assert_eq!(parsed.canonical(), CanonicalEncoding::Br);
        assert_eq!(h.get(ACCEPT_ENCODING).unwrap(), "br");
    }
}
