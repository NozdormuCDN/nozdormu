//! `aws-lc-rs`-exclusive key derivation (`HKDF-SHA256`) and frame authentication (`HMAC-SHA256-128`).

use aws_lc_rs::hkdf::{HKDF_SHA256, KeyType, Salt};
use aws_lc_rs::hmac::{HMAC_SHA256, Key, sign};

use crate::error::MeshError;

const PROBE_HKDF_SALT: &[u8] = b"nozdormu-mesh-probe-v1";
const LSA_HKDF_SALT: &[u8] = b"nozdormu-mesh-lsa-v1";

struct KeyLen32;

impl KeyType for KeyLen32 {
    fn len(&self) -> usize {
        32
    }
}

/// Derives a symmetric 32-byte probe authentication key shared between `node_a` and `node_b`.
///
/// The pair is canonicalized lexicographically (`min || 0x00 || max`) so both endpoints derive
/// the exact same key regardless of direction.
///
/// # Errors
///
/// Returns [`MeshError::Crypto`] if `HKDF-SHA256` expansion fails.
pub fn derive_pair_probe_key(
    cluster_secret: &[u8; 32],
    node_a: &str,
    node_b: &str,
) -> Result<[u8; 32], MeshError> {
    let (lo, hi) = if node_a <= node_b {
        (node_a.as_bytes(), node_b.as_bytes())
    } else {
        (node_b.as_bytes(), node_a.as_bytes())
    };
    let info = [lo, &[0u8], hi];
    let salt = Salt::new(HKDF_SHA256, PROBE_HKDF_SALT);
    let prk = salt.extract(cluster_secret);
    let okm = prk
        .expand(&info, KeyLen32)
        .map_err(|_| MeshError::Crypto("HKDF probe key expand failed".to_owned()))?;
    let mut out = [0u8; 32];
    okm.fill(&mut out)
        .map_err(|_| MeshError::Crypto("HKDF probe key fill failed".to_owned()))?;
    Ok(out)
}

/// Derives a 32-byte LSA origination key bound to `originator`.
///
/// # Errors
///
/// Returns [`MeshError::Crypto`] if `HKDF-SHA256` expansion fails.
pub fn derive_lsa_origin_key(
    cluster_secret: &[u8; 32],
    originator: &str,
) -> Result<[u8; 32], MeshError> {
    let info = [originator.as_bytes()];
    let salt = Salt::new(HKDF_SHA256, LSA_HKDF_SALT);
    let prk = salt.extract(cluster_secret);
    let okm = prk
        .expand(&info, KeyLen32)
        .map_err(|_| MeshError::Crypto("HKDF LSA key expand failed".to_owned()))?;
    let mut out = [0u8; 32];
    okm.fill(&mut out)
        .map_err(|_| MeshError::Crypto("HKDF LSA key fill failed".to_owned()))?;
    Ok(out)
}

/// Computes a truncated 128-bit `HMAC-SHA256` authentication tag over `payload`.
#[must_use]
pub fn sign_hmac_128(key_bytes: &[u8; 32], payload: &[u8]) -> [u8; 16] {
    let key = Key::new(HMAC_SHA256, key_bytes);
    let tag = sign(&key, payload);
    let mut out = [0u8; 16];
    out.copy_from_slice(&tag.as_ref()[..16]);
    out
}

/// Constant-time verification of a truncated 128-bit `HMAC-SHA256` authentication tag.
#[must_use]
pub fn verify_hmac_128(key_bytes: &[u8; 32], payload: &[u8], expected: &[u8; 16]) -> bool {
    let actual = sign_hmac_128(key_bytes, payload);
    let mut diff = 0u8;
    for (a, b) in actual.iter().zip(expected.iter()) {
        diff |= a ^ b;
    }
    diff == 0
}
