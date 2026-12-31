//! Build script for `nozdormu-hearth-guard`.
//!
//! Emits `check-cfg` declarations and optionally embeds compile-time Ed25519
//! attestation Root public keys supplied via environment variables:
//! - `HEARTHSTONE_ATTEST_KEYS`: comma-separated `<key_id>=<pem_path_or_64hex>`
//! - `HEARTHSTONE_ATTEST_PUB` + optional `HEARTHSTONE_ATTEST_KEY_ID` (defaults to `hs-root-2026-v1`)

#![forbid(unsafe_code)]

use std::env;
use std::fmt::Write as _;
use std::fs;
use std::io::{self, Write as _};
use std::path::Path;

/// Fixed ASN.1 DER `SubjectPublicKeyInfo` header for an Ed25519 public key (RFC 8410).
const ED25519_SPKI_PREFIX: [u8; 12] = [
    0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
];

#[allow(clippy::disallowed_methods)] // Cargo build script must read OUT_DIR and compile-time key env vars.
fn main() {
    let mut stdout = io::stdout().lock();
    let _ = writeln!(stdout, "cargo:rustc-check-cfg=cfg(hearthstone_enforce)");
    let _ = writeln!(
        stdout,
        "cargo:rustc-check-cfg=cfg(hearthstone_allow_non_hs)"
    );
    let _ = writeln!(stdout, "cargo:rerun-if-env-changed=HEARTHSTONE_ATTEST_KEYS");
    let _ = writeln!(stdout, "cargo:rerun-if-env-changed=HEARTHSTONE_ATTEST_PUB");
    let _ = writeln!(
        stdout,
        "cargo:rerun-if-env-changed=HEARTHSTONE_ATTEST_KEY_ID"
    );

    let mut keys: Vec<(String, [u8; 32])> = Vec::new();

    if let Ok(multi) = env::var("HEARTHSTONE_ATTEST_KEYS") {
        for raw_entry in multi.split(',') {
            let entry = raw_entry.trim();
            if entry.is_empty() {
                continue;
            }
            let Some((key_id, spec)) = entry.split_once('=') else {
                panic!("HEARTHSTONE_ATTEST_KEYS entry must be `<key_id>=<pem_path_or_64hex>`");
            };
            let key_id = key_id.trim();
            assert!(
                !key_id.is_empty(),
                "empty key_id in HEARTHSTONE_ATTEST_KEYS"
            );
            let raw = parse_key_spec(spec.trim());
            keys.push((key_id.to_owned(), raw));
        }
    }

    if let Ok(pub_spec) = env::var("HEARTHSTONE_ATTEST_PUB") {
        let trimmed = pub_spec.trim();
        if !trimmed.is_empty() {
            let key_id = env::var("HEARTHSTONE_ATTEST_KEY_ID")
                .ok()
                .map(|s| s.trim().to_owned())
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| "hs-root-2026-v1".to_owned());
            let raw = parse_key_spec(trimmed);
            keys.push((key_id, raw));
        }
    }

    let mut out = String::from("pub(crate) const COMPILETIME_KEYS: &[(&str, [u8; 32])] = &[\n");
    for (id, raw) in &keys {
        let _ = writeln!(out, "    ({id:?}, {raw:?}),");
    }
    out.push_str("];\n");

    let out_dir = env::var("OUT_DIR").unwrap_or_else(|e| panic!("OUT_DIR missing: {e}"));
    let dest = Path::new(&out_dir).join("compiletime_keys.rs");
    if let Err(err) = fs::write(&dest, out) {
        panic!("failed writing {}: {err}", dest.display());
    }
}

fn parse_key_spec(spec: &str) -> [u8; 32] {
    if spec.len() == 64 && spec.bytes().all(|b| b.is_ascii_hexdigit()) {
        return decode_hex_32(spec);
    }
    let _ = writeln!(io::stdout(), "cargo:rerun-if-changed={spec}");
    let pem = fs::read_to_string(spec)
        .unwrap_or_else(|e| panic!("failed reading Ed25519 public key `{spec}`: {e}"));
    decode_ed25519_spki_pem(&pem)
}

fn decode_hex_32(hex: &str) -> [u8; 32] {
    let bytes = hex.as_bytes();
    let mut out = [0u8; 32];
    for (idx, slot) in out.iter_mut().enumerate() {
        let hi = hex_nibble(bytes[idx * 2]);
        let lo = hex_nibble(bytes[idx * 2 + 1]);
        *slot = (hi << 4) | lo;
    }
    out
}

fn hex_nibble(b: u8) -> u8 {
    match b {
        b'0'..=b'9' => b - b'0',
        b'a'..=b'f' => b - b'a' + 10,
        b'A'..=b'F' => b - b'A' + 10,
        _ => panic!("invalid hex digit in Ed25519 public key"),
    }
}

fn decode_ed25519_spki_pem(pem: &str) -> [u8; 32] {
    let mut b64 = String::new();
    let mut in_body = false;
    for line in pem.lines() {
        let trimmed = line.trim();
        if trimmed == "-----BEGIN PUBLIC KEY-----" {
            in_body = true;
            continue;
        }
        if trimmed == "-----END PUBLIC KEY-----" {
            break;
        }
        if in_body {
            b64.push_str(trimmed);
        }
    }
    let der = decode_base64_std(&b64);
    assert!(
        der.len() == 44 && der[..12] == ED25519_SPKI_PREFIX,
        "PEM is not a valid RFC 8410 Ed25519 SubjectPublicKeyInfo public key"
    );
    let mut raw = [0u8; 32];
    raw.copy_from_slice(&der[12..44]);
    raw
}

fn decode_base64_std(input: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity((input.len() * 3) / 4);
    let mut buf: u32 = 0;
    let mut bits: u32 = 0;
    for b in input.bytes() {
        if b == b'=' {
            break;
        }
        let val: u32 = match b {
            b'A'..=b'Z' => u32::from(b - b'A'),
            b'a'..=b'z' => u32::from(b - b'a' + 26),
            b'0'..=b'9' => u32::from(b - b'0' + 52),
            b'+' => 62,
            b'/' => 63,
            _ => panic!("invalid base64 character in PEM public key"),
        };
        buf = (buf << 6) | val;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(((buf >> bits) & 0xff) as u8);
        }
    }
    out
}
