//! Secret-bearing wrappers and control-plane AEAD sealed blob envelopes.

use std::fmt;

use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop};

/// Plaintext secret string transmitted over mTLS or held briefly in memory.
///
/// Zeroizes its buffer on drop and redacts its value in [`fmt::Debug`].
#[derive(Clone, PartialEq, Eq, Default, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(transparent)]
pub struct SecretText(String);

impl SecretText {
    /// Wraps a plaintext secret string.
    #[must_use]
    pub fn new(secret: impl Into<String>) -> Self {
        Self(secret.into())
    }

    /// Exposes the underlying secret string slice.
    #[must_use]
    pub fn expose_secret(&self) -> &str {
        &self.0
    }

    /// Returns the raw UTF-8 secret bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        self.0.as_bytes()
    }

    /// Returns `true` if the secret string is empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl fmt::Debug for SecretText {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretText([REDACTED])")
    }
}

impl AsRef<str> for SecretText {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

impl From<String> for SecretText {
    fn from(value: String) -> Self {
        Self(value)
    }
}

impl From<&str> for SecretText {
    fn from(value: &str) -> Self {
        Self(value.to_owned())
    }
}

/// Plaintext secret byte buffer transmitted over mTLS or held briefly in memory.
///
/// Zeroizes its buffer on drop and redacts its contents in [`fmt::Debug`].
#[derive(Clone, PartialEq, Eq, Default, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(transparent)]
pub struct SecretBytes(Vec<u8>);

impl SecretBytes {
    /// Wraps a plaintext secret byte vector.
    #[must_use]
    pub fn new(secret: impl Into<Vec<u8>>) -> Self {
        Self(secret.into())
    }

    /// Exposes the underlying secret byte slice.
    #[must_use]
    pub fn expose_secret(&self) -> &[u8] {
        &self.0
    }

    /// Returns the underlying byte slice.
    #[must_use]
    pub fn as_slice(&self) -> &[u8] {
        &self.0
    }

    /// Returns the number of secret bytes stored.
    #[must_use]
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Returns `true` if the secret buffer is empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl fmt::Debug for SecretBytes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretBytes([REDACTED])")
    }
}

impl AsRef<[u8]> for SecretBytes {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

impl From<Vec<u8>> for SecretBytes {
    fn from(value: Vec<u8>) -> Self {
        Self(value)
    }
}

impl From<&[u8]> for SecretBytes {
    fn from(value: &[u8]) -> Self {
        Self(value.to_vec())
    }
}

/// Control-plane at-rest AEAD envelope (`AES-256-GCM` or `ML-KEM-1024 + HKDF-SHA384 + AES-256-GCM`
/// via `aws-lc-rs`) with AAD binding.
///
/// Edge nodes never receive `SealedBlob` values or the control-plane KEK; the WatchHub projects
/// secrets into edge-plane DTOs over the mTLS H2 channel.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SealedBlob {
    /// Identifier of the control-plane KEK used to seal this payload.
    pub key_id: u32,
    /// 96-bit unique AEAD nonce.
    pub nonce: [u8; 12],
    /// Authenticated ciphertext (including AEAD tag).
    pub ciphertext: Vec<u8>,
    /// Optional envelope algorithm identifier (`None` implies legacy `aes-256-gcm`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub algorithm: Option<String>,
    /// Optional ML-KEM-1024 encapsulated ciphertext bytes when using post-quantum envelope sealing.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kem_ciphertext: Option<Vec<u8>>,
    /// Optional HKDF-SHA384 salt bytes used to derive the per-blob DEK.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hkdf_salt: Option<Vec<u8>>,
}

impl fmt::Debug for SealedBlob {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SealedBlob")
            .field("key_id", &self.key_id)
            .field("nonce", &"[12 bytes]")
            .field("ciphertext_len", &self.ciphertext.len())
            .field("algorithm", &self.algorithm)
            .field(
                "kem_ciphertext_len",
                &self.kem_ciphertext.as_ref().map(Vec::len),
            )
            .field("hkdf_salt_len", &self.hkdf_salt.as_ref().map(Vec::len))
            .finish()
    }
}
