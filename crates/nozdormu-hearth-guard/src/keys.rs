//! Compiled-in Hearthstone Root Ed25519 verification public keys.
//!
//! Offline production keys generated via
//! `python3 runtime/attest.py keygen --out-prefix ... --key-id hs-root-2026-v1`
//! belong in [`BUILTIN_PRODUCTION_KEYS`]. Additional keys can also be injected
//! at compile time via `HEARTHSTONE_ATTEST_KEYS` or `HEARTHSTONE_ATTEST_PUB`.

include!(concat!(env!("OUT_DIR"), "/compiletime_keys.rs"));

/// Production Ed25519 Root public keys compiled into release binaries.
///
/// Primary (`hs-root-2026-v1`) and standby rotation (`hs-root-2026-v2`) keys
/// generated offline via `hearthstone/runtime/attest.py keygen`.
/// Never embed test-vector keys from `test-vectors.json`.
pub(crate) const BUILTIN_PRODUCTION_KEYS: &[(&str, [u8; 32])] = &[
    // SHA-256: 0099a6896ee1512cc9641788da2c28e0a079831c9bd4e999b57c7cc6b9096c04
    (
        "hs-root-2026-v1",
        [
            0x6f, 0xbd, 0xff, 0x65, 0x07, 0x92, 0xec, 0x4b, 0x71, 0x74, 0x2c, 0xb4, 0x16, 0x90,
            0xa2, 0x2f, 0xb4, 0x40, 0x25, 0x39, 0x10, 0x7c, 0x6a, 0x1d, 0x30, 0x6f, 0x77, 0xe9,
            0x4d, 0xab, 0xf4, 0x19,
        ],
    ),
    // SHA-256: 2d637dda8d7e7b8e955d5f2b087768b8d2d53a89989be30251c0e52a3ac1e1f8
    (
        "hs-root-2026-v2",
        [
            0xfa, 0x31, 0xf4, 0xb6, 0x39, 0xe2, 0x97, 0xe1, 0x80, 0xe1, 0x18, 0x22, 0xef, 0x4a,
            0xfe, 0xd9, 0x53, 0xbe, 0x3e, 0xf1, 0x21, 0xb5, 0xd7, 0x63, 0x81, 0x5d, 0x07, 0x62,
            0x56, 0xbc, 0xac, 0x20,
        ],
    ),
];

/// Looks up a trusted Ed25519 public key by `key_id`.
#[must_use]
pub(crate) fn find_trusted_key(key_id: &str) -> Option<[u8; 32]> {
    for &(id, key) in COMPILETIME_KEYS {
        if id == key_id {
            return Some(key);
        }
    }
    for &(id, key) in BUILTIN_PRODUCTION_KEYS {
        if id == key_id {
            return Some(key);
        }
    }
    None
}
