//! Stateless `RFC 7873` / `RFC 9018` Interoperable `DNS` Server Cookies (`SipHash-2-4`).

use std::net::IpAddr;

use nozdormu_dns_wire::{DNS_CLIENT_COOKIE_LEN, DNS_RFC9018_SERVER_COOKIE_LEN, DnsCookie};

/// `RFC 9018` §4.1 interoperable Server Cookie version (`1`).
const RFC9018_VERSION: u8 = 1;

/// Maximum past age in seconds accepted for an `RFC 9018` Server Cookie (`1 hour`, `RFC 9018` §4.3).
const MAX_COOKIE_PAST_SECS: u32 = 3600;

/// Maximum clock-skew future allowance in seconds (`5 minutes`, `RFC 9018` §4.3).
const MAX_COOKIE_FUTURE_SECS: u32 = 300;

/// Refresh threshold in seconds after which a valid Server Cookie is re-minted (`30 minutes`, `RFC 9018` §4.3).
const REFRESH_COOKIE_AGE_SECS: u32 = 1800;

/// Configuration for `RFC 7873` / `RFC 9018` `DNS` Cookies on `UDP` responses.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DnsCookieConfig {
    /// Enables `EDNS0` `DNS` Cookie inspection and `RFC 9018` Server Cookie generation.
    pub enabled: bool,
    /// Exempts queries presenting a cryptographically valid Server Cookie from `RRL` throttling.
    pub bypass_rrl_on_valid_cookie: bool,
    /// When `true`, queries carrying an invalid/expired Server Cookie (or missing one when strictly
    /// required) immediately receive `RCODE = BADCOOKIE` (`23`) instead of normal resolution.
    pub enforce_badcookie: bool,
    /// Optional explicit 128-bit primary secret (`None` generates an ephemeral CSPRNG secret at startup).
    pub secret: Option<[u8; 16]>,
    /// Optional 128-bit rollover standby secret accepted during verification.
    pub previous_secret: Option<[u8; 16]>,
}

impl Default for DnsCookieConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            bypass_rrl_on_valid_cookie: true,
            enforce_badcookie: false,
            secret: None,
            previous_secret: None,
        }
    }
}

/// Outcome of evaluating an inbound query's optional [`DnsCookie`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CookieEvaluation {
    /// Whether the client proved source-IP reachability with a valid `RFC 9018` Server Cookie.
    pub verified: bool,
    /// Server Cookie to echo in the `EDNS0` `OPT` response record, if any.
    pub reply_cookie: Option<DnsCookie>,
    /// When `true`, the server must immediately reply with `RCODE = BADCOOKIE` (`23`).
    pub reject_badcookie: bool,
}

/// Stateless `RFC 9018` `SipHash-2-4` `DNS` Server Cookie signer and verifier.
#[derive(Debug, Clone)]
pub struct DnsCookieEngine {
    enabled: bool,
    bypass_rrl_on_valid_cookie: bool,
    enforce_badcookie: bool,
    primary_secret: [u8; 16],
    previous_secret: Option<[u8; 16]>,
}

impl DnsCookieEngine {
    /// Constructs a [`DnsCookieEngine`] from `config`, drawing an ephemeral CSPRNG secret via
    /// `aws-lc-rs` when `config.secret` is `None`.
    #[must_use]
    pub fn new(config: DnsCookieConfig) -> Self {
        let primary_secret = config.secret.unwrap_or_else(|| {
            let mut key = [0u8; 16];
            if aws_lc_rs::rand::fill(&mut key).is_err() {
                key = *b"nozdormu-cookie!";
            }
            key
        });
        Self {
            enabled: config.enabled,
            bypass_rrl_on_valid_cookie: config.bypass_rrl_on_valid_cookie,
            enforce_badcookie: config.enforce_badcookie,
            primary_secret,
            previous_secret: config.previous_secret,
        }
    }

    /// Returns whether `DNS` Cookie processing is enabled.
    #[must_use]
    #[inline]
    pub const fn is_enabled(&self) -> bool {
        self.enabled
    }

    /// Returns whether verified Server Cookies bypass `RRL` limits.
    #[must_use]
    #[inline]
    pub const fn bypass_rrl_on_valid_cookie(&self) -> bool {
        self.bypass_rrl_on_valid_cookie
    }

    /// Evaluates an optional inbound [`DnsCookie`] for `client_ip` at `now_unix` seconds (`0` allocations).
    #[must_use]
    pub fn evaluate(
        &self,
        inbound: Option<DnsCookie>,
        client_ip: IpAddr,
        now_unix: u32,
    ) -> CookieEvaluation {
        if !self.enabled {
            return CookieEvaluation {
                verified: false,
                reply_cookie: None,
                reject_badcookie: false,
            };
        }
        let Some(cookie) = inbound else {
            return CookieEvaluation {
                verified: false,
                reply_cookie: None,
                reject_badcookie: false,
            };
        };

        let Some(server_bytes) = cookie.server() else {
            let fresh = self.mint_cookie(cookie.client, client_ip, now_unix);
            return CookieEvaluation {
                verified: false,
                reply_cookie: Some(fresh),
                reject_badcookie: self.enforce_badcookie,
            };
        };

        if let Some(ts) =
            self.verify_server_cookie(cookie.client, server_bytes, client_ip, now_unix)
        {
            // Refresh the Server Cookie if it is older than 30 minutes or signed by `previous_secret`.
            let needs_refresh = now_unix.wrapping_sub(ts) >= REFRESH_COOKIE_AGE_SECS
                || !self.matches_secret(
                    &self.primary_secret,
                    cookie.client,
                    server_bytes,
                    client_ip,
                );
            let reply = if needs_refresh {
                self.mint_cookie(cookie.client, client_ip, now_unix)
            } else {
                cookie
            };
            return CookieEvaluation {
                verified: true,
                reply_cookie: Some(reply),
                reject_badcookie: false,
            };
        }

        let fresh = self.mint_cookie(cookie.client, client_ip, now_unix);
        CookieEvaluation {
            verified: false,
            reply_cookie: Some(fresh),
            reject_badcookie: self.enforce_badcookie,
        }
    }

    /// Mints an `RFC 9018` 16-octet interoperable Server Cookie wrapped with `client_cookie`.
    #[must_use]
    pub fn mint_cookie(
        &self,
        client_cookie: [u8; DNS_CLIENT_COOKIE_LEN],
        client_ip: IpAddr,
        now_unix: u32,
    ) -> DnsCookie {
        let server =
            compute_rfc9018_server_cookie(&self.primary_secret, client_cookie, client_ip, now_unix);
        DnsCookie::with_rfc9018_server(client_cookie, server)
    }

    fn verify_server_cookie(
        &self,
        client_cookie: [u8; DNS_CLIENT_COOKIE_LEN],
        server_bytes: &[u8],
        client_ip: IpAddr,
        now_unix: u32,
    ) -> Option<u32> {
        if server_bytes.len() != DNS_RFC9018_SERVER_COOKIE_LEN {
            return None;
        }
        if server_bytes[0] != RFC9018_VERSION {
            return None;
        }
        let ts = u32::from_be_bytes([
            server_bytes[4],
            server_bytes[5],
            server_bytes[6],
            server_bytes[7],
        ]);
        if !timestamp_within_window(ts, now_unix) {
            return None;
        }

        if self.matches_secret(&self.primary_secret, client_cookie, server_bytes, client_ip) {
            return Some(ts);
        }
        if let Some(prev) = &self.previous_secret
            && self.matches_secret(prev, client_cookie, server_bytes, client_ip)
        {
            return Some(ts);
        }
        None
    }

    fn matches_secret(
        &self,
        secret: &[u8; 16],
        client_cookie: [u8; DNS_CLIENT_COOKIE_LEN],
        server_bytes: &[u8],
        client_ip: IpAddr,
    ) -> bool {
        let _ = self;
        if server_bytes.len() != DNS_RFC9018_SERVER_COOKIE_LEN {
            return false;
        }
        let mut header_prefix = [0u8; 8];
        header_prefix.copy_from_slice(&server_bytes[..8]);
        let expected_mac = compute_rfc9018_mac(secret, client_cookie, header_prefix, client_ip);
        // Constant-time 8-byte comparison.
        let mut diff = 0u8;
        for i in 0..8 {
            diff |= server_bytes[8 + i] ^ expected_mac[i];
        }
        diff == 0
    }
}

const fn timestamp_within_window(cookie_ts: u32, now_unix: u32) -> bool {
    let past_delta = now_unix.wrapping_sub(cookie_ts);
    if past_delta <= MAX_COOKIE_PAST_SECS {
        return true;
    }
    let future_delta = cookie_ts.wrapping_sub(now_unix);
    future_delta <= MAX_COOKIE_FUTURE_SECS
}

/// Computes a 16-octet `RFC 9018` interoperable Server Cookie:
/// `[ Version=1 (1B) | Reserved=0 (3B) | Timestamp BE (4B) | SipHash-2-4 LE (8B) ]`.
#[must_use]
pub fn compute_rfc9018_server_cookie(
    secret: &[u8; 16],
    client_cookie: [u8; DNS_CLIENT_COOKIE_LEN],
    client_ip: IpAddr,
    timestamp_unix: u32,
) -> [u8; DNS_RFC9018_SERVER_COOKIE_LEN] {
    let ts = timestamp_unix.to_be_bytes();
    let prefix = [RFC9018_VERSION, 0, 0, 0, ts[0], ts[1], ts[2], ts[3]];
    let mac = compute_rfc9018_mac(secret, client_cookie, prefix, client_ip);
    let mut out = [0u8; DNS_RFC9018_SERVER_COOKIE_LEN];
    out[..8].copy_from_slice(&prefix);
    out[8..16].copy_from_slice(&mac);
    out
}

fn compute_rfc9018_mac(
    secret: &[u8; 16],
    client_cookie: [u8; DNS_CLIENT_COOKIE_LEN],
    server_prefix: [u8; 8],
    client_ip: IpAddr,
) -> [u8; 8] {
    let mut input = [0u8; 32];
    input[0..8].copy_from_slice(&client_cookie);
    input[8..16].copy_from_slice(&server_prefix);
    let total_len = match client_ip {
        IpAddr::V4(v4) => {
            input[16..20].copy_from_slice(&v4.octets());
            20
        }
        IpAddr::V6(v6) => {
            input[16..32].copy_from_slice(&v6.octets());
            32
        }
    };
    siphash24(secret, &input[..total_len]).to_le_bytes()
}

/// Pure-Rust zero-unsafe `SipHash-2-4` (`RFC 9018` §4.4).
#[must_use]
pub fn siphash24(key: &[u8; 16], msg: &[u8]) -> u64 {
    let k0 = u64::from_le_bytes([
        key[0], key[1], key[2], key[3], key[4], key[5], key[6], key[7],
    ]);
    let k1 = u64::from_le_bytes([
        key[8], key[9], key[10], key[11], key[12], key[13], key[14], key[15],
    ]);

    let mut v0 = 0x736f_6d65_7073_6575u64 ^ k0;
    let mut v1 = 0x646f_7261_6e64_6f6du64 ^ k1;
    let mut v2 = 0x6c79_6765_6e65_7261u64 ^ k0;
    let mut v3 = 0x7465_6462_7974_6573u64 ^ k1;

    let full_blocks = msg.len() / 8;
    for blk in 0..full_blocks {
        let off = blk * 8;
        let m = u64::from_le_bytes([
            msg[off],
            msg[off + 1],
            msg[off + 2],
            msg[off + 3],
            msg[off + 4],
            msg[off + 5],
            msg[off + 6],
            msg[off + 7],
        ]);
        v3 ^= m;
        sip_round(&mut v0, &mut v1, &mut v2, &mut v3);
        sip_round(&mut v0, &mut v1, &mut v2, &mut v3);
        v0 ^= m;
    }

    #[allow(clippy::cast_possible_truncation)]
    let mut last = ((msg.len() & 0xFF) as u64) << 56;
    let rem = &msg[full_blocks * 8..];
    for (idx, &byte) in rem.iter().enumerate() {
        last |= u64::from(byte) << (idx * 8);
    }

    v3 ^= last;
    sip_round(&mut v0, &mut v1, &mut v2, &mut v3);
    sip_round(&mut v0, &mut v1, &mut v2, &mut v3);
    v0 ^= last;

    v2 ^= 0xFF;
    sip_round(&mut v0, &mut v1, &mut v2, &mut v3);
    sip_round(&mut v0, &mut v1, &mut v2, &mut v3);
    sip_round(&mut v0, &mut v1, &mut v2, &mut v3);
    sip_round(&mut v0, &mut v1, &mut v2, &mut v3);

    v0 ^ v1 ^ v2 ^ v3
}

#[inline]
const fn sip_round(v0: &mut u64, v1: &mut u64, v2: &mut u64, v3: &mut u64) {
    *v0 = v0.wrapping_add(*v1);
    *v1 = v1.rotate_left(13) ^ *v0;
    *v0 = v0.rotate_left(32);
    *v2 = v2.wrapping_add(*v3);
    *v3 = v3.rotate_left(16) ^ *v2;
    *v0 = v0.wrapping_add(*v3);
    *v3 = v3.rotate_left(21) ^ *v0;
    *v2 = v2.wrapping_add(*v1);
    *v1 = v1.rotate_left(17) ^ *v2;
    *v2 = v2.rotate_left(32);
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
    use std::str::FromStr;

    use nozdormu_dns_wire::DnsCookie;

    use super::{DnsCookieConfig, DnsCookieEngine, compute_rfc9018_server_cookie};

    #[test]
    fn rfc9018_appendix_a1_and_a2_official_vectors() {
        let secret = [
            0xe5, 0xe9, 0x73, 0xe5, 0xa6, 0xb2, 0xa4, 0x3f, 0x48, 0xe7, 0xdc, 0x84, 0x9e, 0x37,
            0xbf, 0xcf,
        ];
        let client_cookie = [0x24, 0x64, 0xc4, 0xab, 0xcf, 0x10, 0xc9, 0x57];
        let client_ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 100));
        let ts = 1_559_731_985u32;

        let server = compute_rfc9018_server_cookie(&secret, client_cookie, client_ip, ts);
        assert_eq!(
            server,
            [
                0x01, 0x00, 0x00, 0x00, 0x5c, 0xf7, 0x9f, 0x11, 0x1f, 0x81, 0x30, 0xc3, 0xee, 0xe2,
                0x94, 0x80
            ]
        );

        let engine = DnsCookieEngine::new(DnsCookieConfig {
            enabled: true,
            bypass_rrl_on_valid_cookie: true,
            enforce_badcookie: true,
            secret: Some(secret),
            previous_secret: None,
        });

        // Client-only cookie triggers BadCookie when enforce_badcookie=true, returning fresh Server Cookie.
        let eval_init = engine.evaluate(Some(DnsCookie::new_client(client_cookie)), client_ip, ts);
        assert!(!eval_init.verified);
        assert!(eval_init.reject_badcookie);
        let minted = eval_init.reply_cookie.expect("minted cookie");
        assert_eq!(minted.server(), Some(server.as_slice()));

        // Valid Server Cookie verifies for exact client IP and rejects spoofed IP or expired timestamp.
        let eval_ok = engine.evaluate(Some(minted), client_ip, ts + 600);
        assert!(eval_ok.verified);
        assert!(!eval_ok.reject_badcookie);

        let spoofed_ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 101));
        let eval_spoof = engine.evaluate(Some(minted), spoofed_ip, ts + 600);
        assert!(!eval_spoof.verified);
        assert!(eval_spoof.reject_badcookie);

        let eval_expired = engine.evaluate(Some(minted), client_ip, ts + 3601);
        assert!(!eval_expired.verified);

        // IPv6 verification and secret rollover.
        let v6_ip = IpAddr::V6(Ipv6Addr::from_str("2001:db8::1").expect("v6"));
        let old_secret = [0x11u8; 16];
        let new_secret = [0x22u8; 16];
        let old_srv = compute_rfc9018_server_cookie(&old_secret, client_cookie, v6_ip, ts);
        let rollover_engine = DnsCookieEngine::new(DnsCookieConfig {
            enabled: true,
            bypass_rrl_on_valid_cookie: true,
            enforce_badcookie: false,
            secret: Some(new_secret),
            previous_secret: Some(old_secret),
        });
        let eval_roll = rollover_engine.evaluate(
            Some(DnsCookie::with_rfc9018_server(client_cookie, old_srv)),
            v6_ip,
            ts + 10,
        );
        assert!(eval_roll.verified);
        // Reply cookie is automatically re-signed under `new_secret`.
        let refreshed = eval_roll.reply_cookie.expect("refreshed");
        assert_ne!(refreshed.server(), Some(old_srv.as_slice()));
    }
}
