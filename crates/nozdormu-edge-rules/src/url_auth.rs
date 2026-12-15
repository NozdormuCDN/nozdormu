//! Constant-time HMAC-SHA256 URL Auth anti-hotlinking signature verifier.

use std::time::{SystemTime, UNIX_EPOCH};

use aws_lc_rs::hmac;
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use http::Uri;
use nozdormu_proto::{EdgeUrlAuthConfig, UrlAuthMode};

/// Result of verifying a signed URL request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UrlAuthDecision {
    /// Signature is cryptographically valid and within its expiration window.
    Valid,
    /// Required signature or expiration query parameter is missing or malformed.
    MissingOrMalformed,
    /// Signature timestamp has expired (or exceeds `ttl_secs`).
    Expired,
    /// HMAC-SHA256 signature verification failed.
    InvalidSignature,
}

/// Constant-time HMAC-SHA256 URL Auth verifier compiled from [`EdgeUrlAuthConfig`].
#[derive(Clone)]
pub struct UrlAuthVerifier {
    key: hmac::Key,
    secret_id: String,
    ttl_secs: u64,
    param_name: String,
    sign_mode: UrlAuthMode,
}

impl std::fmt::Debug for UrlAuthVerifier {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UrlAuthVerifier")
            .field("secret_id", &self.secret_id)
            .field("ttl_secs", &self.ttl_secs)
            .field("param_name", &self.param_name)
            .field("sign_mode", &self.sign_mode)
            .finish_non_exhaustive()
    }
}

impl UrlAuthVerifier {
    /// Builds a [`UrlAuthVerifier`] from an edge-ready [`EdgeUrlAuthConfig`].
    #[must_use]
    pub fn new(config: &EdgeUrlAuthConfig) -> Self {
        Self {
            key: hmac::Key::new(hmac::HMAC_SHA256, config.secret.as_bytes()),
            secret_id: config.secret_id.clone(),
            ttl_secs: config.ttl_secs,
            param_name: config.param_name.clone(),
            sign_mode: config.sign_mode,
        }
    }

    /// Verifies `uri` against the current wall-clock Unix timestamp.
    #[must_use]
    pub fn verify_uri(&self, uri: &Uri) -> UrlAuthDecision {
        let now_secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        self.verify_uri_at(uri, now_secs)
    }

    /// Verifies `uri` against an explicit Unix timestamp in seconds (`now_secs`).
    ///
    /// Supports both `<param_name>=<sig>&exp=<unix_secs>` and packed
    /// `<param_name>=<unix_secs>-<sig>` query representations.
    #[must_use]
    pub fn verify_uri_at(&self, uri: &Uri, now_secs: u64) -> UrlAuthDecision {
        let Some(query) = uri.query() else {
            return UrlAuthDecision::MissingOrMalformed;
        };

        let mut sig_raw: Option<&str> = None;
        let mut exp_raw: Option<&str> = None;

        for pair in query.split('&') {
            if let Some((k, v)) = pair.split_once('=') {
                if k == self.param_name {
                    sig_raw = Some(v);
                } else if k == "exp" {
                    exp_raw = Some(v);
                }
            }
        }

        let Some(raw_token) = sig_raw else {
            return UrlAuthDecision::MissingOrMalformed;
        };

        let (exp_secs, sig_str) = if let Some(exp_s) = exp_raw {
            let Ok(exp) = exp_s.parse::<u64>() else {
                return UrlAuthDecision::MissingOrMalformed;
            };
            (exp, raw_token)
        } else if let Some((exp_s, sig_s)) = raw_token.split_once('-') {
            let Ok(exp) = exp_s.parse::<u64>() else {
                return UrlAuthDecision::MissingOrMalformed;
            };
            (exp, sig_s)
        } else {
            return UrlAuthDecision::MissingOrMalformed;
        };

        if now_secs > exp_secs {
            return UrlAuthDecision::Expired;
        }
        if self.ttl_secs > 0 && exp_secs.saturating_sub(now_secs) > self.ttl_secs {
            return UrlAuthDecision::Expired;
        }

        let Some(tag_bytes) = decode_signature(sig_str, self.sign_mode) else {
            return UrlAuthDecision::MissingOrMalformed;
        };

        let msg = canonical_signing_input(uri.path(), exp_secs);
        if hmac::verify(&self.key, msg.as_bytes(), &tag_bytes).is_ok() {
            UrlAuthDecision::Valid
        } else {
            UrlAuthDecision::InvalidSignature
        }
    }
}

/// Computes an encoded HMAC-SHA256 signature token for `(path, exp_unix_secs)`.
#[must_use]
pub fn sign_url_token(secret: &[u8], path: &str, exp_unix_secs: u64, mode: UrlAuthMode) -> String {
    let key = hmac::Key::new(hmac::HMAC_SHA256, secret);
    let msg = canonical_signing_input(path, exp_unix_secs);
    let tag = hmac::sign(&key, msg.as_bytes());
    match mode {
        UrlAuthMode::HmacSha256Hex => encode_lower_hex(tag.as_ref()),
        UrlAuthMode::HmacSha256Base64Url => URL_SAFE_NO_PAD.encode(tag.as_ref()),
    }
}

/// Builds a signed path + query string (`<path>?<param_name>=<sig>&exp=<exp>`).
#[must_use]
pub fn build_signed_path(
    secret: &[u8],
    path: &str,
    exp_unix_secs: u64,
    param_name: &str,
    mode: UrlAuthMode,
) -> String {
    let sig = sign_url_token(secret, path, exp_unix_secs, mode);
    if path.contains('?') {
        format!("{path}&{param_name}={sig}&exp={exp_unix_secs}")
    } else {
        format!("{path}?{param_name}={sig}&exp={exp_unix_secs}")
    }
}

fn canonical_signing_input(path: &str, exp_unix_secs: u64) -> String {
    format!("{path}\n{exp_unix_secs}")
}

fn decode_signature(encoded: &str, mode: UrlAuthMode) -> Option<[u8; 32]> {
    match mode {
        UrlAuthMode::HmacSha256Hex => {
            let bytes = encoded.as_bytes();
            if bytes.len() != 64 {
                return None;
            }
            let mut out = [0u8; 32];
            let (pairs, _) = bytes.as_chunks::<2>();
            for (i, pair) in pairs.iter().enumerate() {
                let hi = hex_nibble(pair[0])?;
                let lo = hex_nibble(pair[1])?;
                out[i] = (hi << 4) | lo;
            }
            Some(out)
        }
        UrlAuthMode::HmacSha256Base64Url => {
            let decoded = URL_SAFE_NO_PAD.decode(encoded).ok()?;
            let arr: [u8; 32] = decoded.try_into().ok()?;
            Some(arr)
        }
    }
}

const fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn encode_lower_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

#[cfg(test)]
mod tests {
    use nozdormu_proto::SecretText;

    use super::*;

    #[test]
    fn verifies_hex_and_base64url_tokens_and_rejects_expired_or_tampered() {
        let secret = b"edge-secret-key";
        for mode in [UrlAuthMode::HmacSha256Hex, UrlAuthMode::HmacSha256Base64Url] {
            let cfg = EdgeUrlAuthConfig {
                secret_id: "k1".to_owned(),
                secret: SecretText::new("edge-secret-key"),
                ttl_secs: 300,
                param_name: "sig".to_owned(),
                sign_mode: mode,
            };
            let verifier = UrlAuthVerifier::new(&cfg);
            let signed = build_signed_path(secret, "/videos/clip.mp4", 1_700_000_200, "sig", mode);
            let uri: Uri = signed.parse().unwrap();

            assert_eq!(
                verifier.verify_uri_at(&uri, 1_700_000_000),
                UrlAuthDecision::Valid
            );
            assert_eq!(
                verifier.verify_uri_at(&uri, 1_700_000_201),
                UrlAuthDecision::Expired
            );

            let tampered: Uri = signed
                .replace("/videos/clip.mp4", "/videos/other.mp4")
                .parse()
                .unwrap();
            assert_eq!(
                verifier.verify_uri_at(&tampered, 1_700_000_000),
                UrlAuthDecision::InvalidSignature
            );
        }
    }
}
