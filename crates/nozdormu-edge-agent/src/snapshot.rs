//! Post-quantum `ML-KEM-1024` + `HKDF-SHA384` + `AES-256-GCM` (`aws-lc-rs`) encryption for
//! offline autonomous `snapshot.enc` storage, with lossless migration from legacy 32-byte
//! `NOZSNAP1` snapshots.

use std::fs;
use std::path::{Path, PathBuf};

use aws_lc_rs::aead::{AES_256_GCM, Aad, LessSafeKey, Nonce, UnboundKey};
use aws_lc_rs::hkdf::{HKDF_SHA384, Salt};
use aws_lc_rs::kem::{Ciphertext, DecapsulationKey, EncapsulationKey, ML_KEM_1024};
use aws_lc_rs::rand::{SecureRandom as _, SystemRandom};
use nozdormu_proto::EdgeClusterSnapshot;
use parking_lot::Mutex;
use zeroize::Zeroizing;

use crate::error::AgentError;
use crate::identity::write_atomic;

const KEY_MAGIC_V1: &[u8; 8] = b"NOZKEMK1";
const ML_KEM_1024_EK_LEN: usize = 1568;
const ML_KEM_1024_DK_LEN: usize = 3168;
const ML_KEM_1024_CT_LEN: usize = 1568;
const KEM_KEY_V1_LEN: usize = KEY_MAGIC_V1.len() + ML_KEM_1024_EK_LEN + ML_KEM_1024_DK_LEN;

const LEGACY_SNAPSHOT_MAGIC: &[u8; 8] = b"NOZSNAP1";
const LEGACY_SNAPSHOT_AAD: &[u8] = b"nozdormu-edge-snapshot-v1";

const SNAPSHOT_MAGIC_V2: &[u8; 8] = b"NOZSNAP2";
const SNAPSHOT_HKDF_INFO_V2: &[u8] = b"nozdormu-edge-snapshot-v2";
const HKDF_SALT_LEN: usize = 16;
const NONCE_LEN: usize = 12;
const SNAPSHOT_V2_AAD_LEN: usize = SNAPSHOT_MAGIC_V2.len() + ML_KEM_1024_CT_LEN + HKDF_SALT_LEN;
const SNAPSHOT_V2_HEADER_LEN: usize = SNAPSHOT_V2_AAD_LEN + NONCE_LEN;

struct KemKeyPair {
    ek: EncapsulationKey,
    dk: DecapsulationKey,
}

/// Post-quantum `ML-KEM-1024` + `HKDF-SHA384` + `AES-256-GCM` cipher backed by `snapshot.key`
/// (`0o600`) for sealing/unsealing `snapshot.enc`, with backward-compatible decryption of legacy
/// `NOZSNAP1` snapshots.
pub struct SnapshotCipher {
    kem: Option<KemKeyPair>,
    legacy_key: Option<LessSafeKey>,
    pending_key_upgrade: Mutex<Option<PathBuf>>,
    rng: SystemRandom,
}

impl std::fmt::Debug for SnapshotCipher {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let algorithm = if self.kem.is_some() {
            "ML-KEM-1024+HKDF-SHA384+AES-256-GCM"
        } else {
            "AES-256-GCM"
        };
        f.debug_struct("SnapshotCipher")
            .field("algorithm", &algorithm)
            .field("has_legacy_key", &self.legacy_key.is_some())
            .finish_non_exhaustive()
    }
}

impl SnapshotCipher {
    /// Constructs a legacy-compatible [`SnapshotCipher`] from a raw 32-byte `AES-256-GCM` key.
    ///
    /// # Errors
    ///
    /// Returns [`AgentError::Crypto`] if key setup fails.
    pub fn from_raw_key(raw_key: &[u8; 32]) -> Result<Self, AgentError> {
        let legacy_key = build_aes_key(raw_key, "failed to initialize AES-256-GCM key")?;
        Ok(Self {
            kem: None,
            legacy_key: Some(legacy_key),
            pending_key_upgrade: Mutex::new(None),
            rng: SystemRandom::new(),
        })
    }

    /// Loads `key_path` if present (`NOZKEMK1` 4744-byte `ML-KEM-1024` keypair, or legacy 32 raw
    /// bytes / 64 hex chars), or generates a fresh `ML-KEM-1024` keypair and persists it
    /// atomically as `NOZKEMK1` with `0o600` permissions.
    ///
    /// When a legacy 32-byte (or 64-hex) `snapshot.key` is found, this method retains the legacy
    /// `AES-256-GCM` key in memory so existing `NOZSNAP1` snapshots remain readable and **does not**
    /// overwrite `key_path` until a `NOZSNAP2` snapshot is atomically written and renamed by
    /// [`Self::save_snapshot`] (or via [`Self::load_or_generate_for_snapshot`] when no
    /// `snapshot.enc` exists yet).
    ///
    /// # Errors
    ///
    /// Returns [`AgentError`] on I/O, CSPRNG, or malformed key file errors.
    pub fn load_or_generate(key_path: &Path) -> Result<Self, AgentError> {
        if key_path.exists() {
            let raw = Zeroizing::new(fs::read(key_path).map_err(|source| AgentError::IoPath {
                path: key_path.to_path_buf(),
                source,
            })?);

            if raw.starts_with(KEY_MAGIC_V1) || raw.len() == KEM_KEY_V1_LEN {
                return Self::parse_kem_key_v1(&raw);
            }

            let mut legacy_bytes = Zeroizing::new([0u8; 32]);
            if raw.len() == 32 {
                legacy_bytes.copy_from_slice(&raw);
            } else {
                let s = std::str::from_utf8(&raw).map_err(|_| {
                    AgentError::Crypto(format!(
                        "snapshot key `{}` must be NOZKEMK1 (4744 bytes) or legacy 32 raw bytes / 64 hex chars",
                        key_path.display()
                    ))
                })?;
                let decoded = decode_hex_32(s.trim())?;
                *legacy_bytes = decoded;
            }

            let legacy_key = build_aes_key(
                &legacy_bytes,
                "failed to initialize legacy AES-256-GCM snapshot key",
            )?;
            let kem = generate_kem_keypair()?;
            return Ok(Self {
                kem: Some(kem),
                legacy_key: Some(legacy_key),
                pending_key_upgrade: Mutex::new(Some(key_path.to_path_buf())),
                rng: SystemRandom::new(),
            });
        }

        let kem = generate_kem_keypair()?;
        let encoded = encode_kem_key_v1(&kem.ek, &kem.dk)?;
        write_atomic(key_path, &encoded, true)?;
        Ok(Self {
            kem: Some(kem),
            legacy_key: None,
            pending_key_upgrade: Mutex::new(None),
            rng: SystemRandom::new(),
        })
    }

    /// Loads or generates `snapshot.key` with awareness of `snapshot_path`.
    ///
    /// If `key_path` holds a legacy 32-byte key and `snapshot_path` does not exist on disk yet,
    /// `key_path` is immediately upgraded atomically to `NOZKEMK1` (`0o600`). If `snapshot_path`
    /// already exists, the legacy 32-byte key on disk is preserved untouched until the first
    /// `NOZSNAP2` snapshot is atomically written and renamed by [`Self::save_snapshot`].
    ///
    /// # Errors
    ///
    /// Returns [`AgentError`] on I/O, CSPRNG, or malformed key file errors.
    pub fn load_or_generate_for_snapshot(
        key_path: &Path,
        snapshot_path: &Path,
    ) -> Result<Self, AgentError> {
        let cipher = Self::load_or_generate(key_path)?;
        if !snapshot_path.is_file() {
            cipher.commit_pending_key_upgrade()?;
        }
        Ok(cipher)
    }

    fn parse_kem_key_v1(raw: &[u8]) -> Result<Self, AgentError> {
        if raw.len() != KEM_KEY_V1_LEN || &raw[..KEY_MAGIC_V1.len()] != KEY_MAGIC_V1 {
            return Err(AgentError::Crypto(format!(
                "invalid NOZKEMK1 snapshot key length/header (expected {KEM_KEY_V1_LEN} bytes, got {})",
                raw.len()
            )));
        }
        let ek_start = KEY_MAGIC_V1.len();
        let dk_start = ek_start + ML_KEM_1024_EK_LEN;
        let ek = EncapsulationKey::new(&ML_KEM_1024, &raw[ek_start..dk_start]).map_err(|_| {
            AgentError::Crypto("invalid ML-KEM-1024 encapsulation key in snapshot.key".to_owned())
        })?;
        let dk = DecapsulationKey::new(&ML_KEM_1024, &raw[dk_start..]).map_err(|_| {
            AgentError::Crypto("invalid ML-KEM-1024 decapsulation key in snapshot.key".to_owned())
        })?;
        Ok(Self {
            kem: Some(KemKeyPair { ek, dk }),
            legacy_key: None,
            pending_key_upgrade: Mutex::new(None),
            rng: SystemRandom::new(),
        })
    }

    fn commit_pending_key_upgrade(&self) -> Result<(), AgentError> {
        let mut guard = self.pending_key_upgrade.lock();
        let Some(key_path) = guard.as_ref() else {
            return Ok(());
        };
        let Some(kem) = &self.kem else {
            return Ok(());
        };
        let encoded = encode_kem_key_v1(&kem.ek, &kem.dk)?;
        write_atomic(key_path, &encoded, true)?;
        *guard = None;
        Ok(())
    }

    /// Serializes (`postcard`) and seals `snapshot` using `NOZSNAP2` (`ML-KEM-1024` +
    /// `HKDF-SHA384` + `AES-256-GCM`) when a KEM key is active, or `NOZSNAP1` for raw legacy
    /// ciphers constructed via [`Self::from_raw_key`].
    ///
    /// # Errors
    ///
    /// Returns [`AgentError`] if serialization, KEM encapsulation, HKDF, CSPRNG, or AEAD
    /// encryption fails.
    pub fn seal(&self, snapshot: &EdgeClusterSnapshot) -> Result<Vec<u8>, AgentError> {
        let mut plaintext = Zeroizing::new(postcard::to_stdvec(snapshot)?);

        if let Some(kem) = &self.kem {
            let (kem_ct, shared_secret) = kem
                .ek
                .encapsulate()
                .map_err(|_| AgentError::Crypto("ML-KEM-1024 encapsulation failed".to_owned()))?;
            if kem_ct.as_ref().len() != ML_KEM_1024_CT_LEN {
                return Err(AgentError::Crypto(
                    "unexpected ML-KEM-1024 ciphertext length".to_owned(),
                ));
            }

            let mut salt_bytes = [0u8; HKDF_SALT_LEN];
            self.rng.fill(&mut salt_bytes).map_err(|_| {
                AgentError::Crypto("CSPRNG failure generating snapshot HKDF salt".to_owned())
            })?;

            let mut nonce_bytes = [0u8; NONCE_LEN];
            self.rng.fill(&mut nonce_bytes).map_err(|_| {
                AgentError::Crypto("CSPRNG failure generating AEAD nonce".to_owned())
            })?;

            let dek = derive_dek_v2(shared_secret.as_ref(), &salt_bytes)?;

            let mut out = Vec::with_capacity(
                SNAPSHOT_V2_HEADER_LEN + plaintext.len() + AES_256_GCM.tag_len(),
            );
            out.extend_from_slice(SNAPSHOT_MAGIC_V2);
            out.extend_from_slice(kem_ct.as_ref());
            out.extend_from_slice(&salt_bytes);

            let nonce = Nonce::assume_unique_for_key(nonce_bytes);
            dek.seal_in_place_append_tag(
                nonce,
                Aad::from(&out[..SNAPSHOT_V2_AAD_LEN]),
                &mut *plaintext,
            )
            .map_err(|_| AgentError::Crypto("AES-256-GCM seal failed for NOZSNAP2".to_owned()))?;

            out.extend_from_slice(&nonce_bytes);
            out.extend_from_slice(&plaintext);
            return Ok(out);
        }

        let Some(legacy_key) = &self.legacy_key else {
            return Err(AgentError::Crypto(
                "snapshot cipher has no active encryption key".to_owned(),
            ));
        };
        let mut nonce_bytes = [0u8; NONCE_LEN];
        self.rng
            .fill(&mut nonce_bytes)
            .map_err(|_| AgentError::Crypto("CSPRNG failure generating AEAD nonce".to_owned()))?;
        let nonce = Nonce::assume_unique_for_key(nonce_bytes);
        legacy_key
            .seal_in_place_append_tag(nonce, Aad::from(LEGACY_SNAPSHOT_AAD), &mut *plaintext)
            .map_err(|_| AgentError::Crypto("AES-256-GCM seal failed".to_owned()))?;

        let mut out = Vec::with_capacity(LEGACY_SNAPSHOT_MAGIC.len() + NONCE_LEN + plaintext.len());
        out.extend_from_slice(LEGACY_SNAPSHOT_MAGIC);
        out.extend_from_slice(&nonce_bytes);
        out.extend_from_slice(&plaintext);
        Ok(out)
    }

    /// Decrypts, authenticates, and deserializes either a `NOZSNAP2` (`ML-KEM-1024`) or legacy
    /// `NOZSNAP1` (`AES-256-GCM`) `snapshot.enc` payload.
    ///
    /// # Errors
    ///
    /// Returns [`AgentError`] if magic header, length, KEM decapsulation, AEAD tag verification,
    /// or `postcard` decoding fails.
    pub fn open(&self, blob: &[u8]) -> Result<EdgeClusterSnapshot, AgentError> {
        if blob.len() < SNAPSHOT_MAGIC_V2.len() {
            return Err(AgentError::Crypto(
                "encrypted snapshot payload is truncated".to_owned(),
            ));
        }

        let magic = &blob[..SNAPSHOT_MAGIC_V2.len()];
        if magic == SNAPSHOT_MAGIC_V2 {
            let min_len = SNAPSHOT_V2_HEADER_LEN + AES_256_GCM.tag_len();
            if blob.len() < min_len {
                return Err(AgentError::Crypto(
                    "encrypted NOZSNAP2 snapshot payload is truncated".to_owned(),
                ));
            }
            let Some(kem) = &self.kem else {
                return Err(AgentError::Crypto(
                    "NOZSNAP2 snapshot requires an ML-KEM-1024 snapshot key".to_owned(),
                ));
            };

            let kem_ct_start = SNAPSHOT_MAGIC_V2.len();
            let salt_start = kem_ct_start + ML_KEM_1024_CT_LEN;
            let nonce_start = salt_start + HKDF_SALT_LEN;
            let ct_start = nonce_start + NONCE_LEN;

            let kem_ct = &blob[kem_ct_start..salt_start];
            let salt = &blob[salt_start..nonce_start];
            let nonce_bytes: [u8; NONCE_LEN] = blob[nonce_start..ct_start]
                .try_into()
                .map_err(|_| AgentError::Crypto("invalid snapshot nonce length".to_owned()))?;
            let aad = &blob[..nonce_start];

            let shared_secret = kem.dk.decapsulate(Ciphertext::from(kem_ct)).map_err(|_| {
                AgentError::Crypto("ML-KEM-1024 decapsulation failed for snapshot.enc".to_owned())
            })?;
            let dek = derive_dek_v2(shared_secret.as_ref(), salt)?;

            let mut in_out = Zeroizing::new(blob[ct_start..].to_vec());
            let plaintext = dek
                .open_in_place(
                    Nonce::assume_unique_for_key(nonce_bytes),
                    Aad::from(aad),
                    &mut in_out,
                )
                .map_err(|_| {
                    AgentError::Crypto(
                        "AES-256-GCM authentication failed for NOZSNAP2 snapshot.enc".to_owned(),
                    )
                })?;
            return Ok(postcard::from_bytes(plaintext)?);
        }

        if magic == LEGACY_SNAPSHOT_MAGIC {
            let min_len = LEGACY_SNAPSHOT_MAGIC.len() + NONCE_LEN + AES_256_GCM.tag_len();
            if blob.len() < min_len {
                return Err(AgentError::Crypto(
                    "encrypted snapshot payload is truncated".to_owned(),
                ));
            }
            let Some(legacy_key) = &self.legacy_key else {
                return Err(AgentError::Crypto(
                    "legacy NOZSNAP1 snapshot requires a 32-byte snapshot.key".to_owned(),
                ));
            };

            let nonce_start = LEGACY_SNAPSHOT_MAGIC.len();
            let ct_start = nonce_start + NONCE_LEN;
            let nonce_bytes: [u8; NONCE_LEN] = blob[nonce_start..ct_start]
                .try_into()
                .map_err(|_| AgentError::Crypto("invalid snapshot nonce length".to_owned()))?;
            let mut in_out = Zeroizing::new(blob[ct_start..].to_vec());
            let plaintext = legacy_key
                .open_in_place(
                    Nonce::assume_unique_for_key(nonce_bytes),
                    Aad::from(LEGACY_SNAPSHOT_AAD),
                    &mut in_out,
                )
                .map_err(|_| {
                    AgentError::Crypto(
                        "AES-256-GCM authentication failed for snapshot.enc".to_owned(),
                    )
                })?;
            return Ok(postcard::from_bytes(plaintext)?);
        }

        Err(AgentError::Crypto(
            "invalid encrypted snapshot magic header".to_owned(),
        ))
    }

    /// Seals and atomically persists `snapshot` to `snapshot_path` (`tmp -> sync_all -> rename`,
    /// `0o600`), then upgrades any pending legacy 32-byte `snapshot.key` to `NOZKEMK1`.
    ///
    /// # Errors
    ///
    /// Returns [`AgentError`] if encryption or filesystem write fails.
    pub fn save_snapshot(
        &self,
        snapshot_path: &Path,
        snapshot: &EdgeClusterSnapshot,
    ) -> Result<(), AgentError> {
        let sealed = self.seal(snapshot)?;
        write_atomic(snapshot_path, &sealed, true)?;
        self.commit_pending_key_upgrade()?;
        Ok(())
    }

    /// Loads and decrypts `snapshot_path` if it exists; returns `Ok(None)` when missing.
    ///
    /// # Errors
    ///
    /// Returns [`AgentError`] if reading, decrypting, or decoding fails.
    pub fn load_snapshot(
        &self,
        snapshot_path: &Path,
    ) -> Result<Option<EdgeClusterSnapshot>, AgentError> {
        if !snapshot_path.is_file() {
            return Ok(None);
        }
        let blob = fs::read(snapshot_path).map_err(|source| AgentError::IoPath {
            path: snapshot_path.to_path_buf(),
            source,
        })?;
        self.open(&blob).map(Some)
    }
}

fn generate_kem_keypair() -> Result<KemKeyPair, AgentError> {
    let dk = DecapsulationKey::generate(&ML_KEM_1024)
        .map_err(|_| AgentError::Crypto("ML-KEM-1024 key generation failed".to_owned()))?;
    let ek = dk
        .encapsulation_key()
        .map_err(|_| AgentError::Crypto("ML-KEM-1024 public key extraction failed".to_owned()))?;
    Ok(KemKeyPair { ek, dk })
}

fn encode_kem_key_v1(
    ek: &EncapsulationKey,
    dk: &DecapsulationKey,
) -> Result<Zeroizing<Vec<u8>>, AgentError> {
    let ek_bytes = ek
        .key_bytes()
        .map_err(|_| AgentError::Crypto("failed to serialize ML-KEM-1024 ek".to_owned()))?;
    let dk_bytes = dk
        .key_bytes()
        .map_err(|_| AgentError::Crypto("failed to serialize ML-KEM-1024 dk".to_owned()))?;
    if ek_bytes.as_ref().len() != ML_KEM_1024_EK_LEN
        || dk_bytes.as_ref().len() != ML_KEM_1024_DK_LEN
    {
        return Err(AgentError::Crypto(
            "unexpected ML-KEM-1024 key byte lengths".to_owned(),
        ));
    }

    let mut out = Zeroizing::new(Vec::with_capacity(KEM_KEY_V1_LEN));
    out.extend_from_slice(KEY_MAGIC_V1);
    out.extend_from_slice(ek_bytes.as_ref());
    out.extend_from_slice(dk_bytes.as_ref());
    Ok(out)
}

fn derive_dek_v2(shared_secret: &[u8], salt_bytes: &[u8]) -> Result<LessSafeKey, AgentError> {
    let mut dek_bytes = Zeroizing::new([0u8; 32]);
    let prk = Salt::new(HKDF_SHA384, salt_bytes).extract(shared_secret);
    let okm = prk
        .expand(&[SNAPSHOT_HKDF_INFO_V2], &AES_256_GCM)
        .map_err(|_| AgentError::Crypto("HKDF-SHA384 expand failed for snapshot DEK".to_owned()))?;
    okm.fill(&mut *dek_bytes)
        .map_err(|_| AgentError::Crypto("HKDF-SHA384 fill failed for snapshot DEK".to_owned()))?;
    build_aes_key(&dek_bytes, "failed to initialize derived AES-256-GCM DEK")
}

fn build_aes_key(raw_key: &[u8; 32], err_msg: &'static str) -> Result<LessSafeKey, AgentError> {
    let unbound = UnboundKey::new(&AES_256_GCM, raw_key)
        .map_err(|_| AgentError::Crypto(err_msg.to_owned()))?;
    Ok(LessSafeKey::new(unbound))
}

fn decode_hex_32(hex: &str) -> Result<[u8; 32], AgentError> {
    if hex.len() != 64 {
        return Err(AgentError::Crypto(format!(
            "expected 64 hex characters for 32-byte snapshot key, got {}",
            hex.len()
        )));
    }
    let bytes = hex.as_bytes();
    let mut out = [0u8; 32];
    for (idx, dst) in out.iter_mut().enumerate() {
        let hi = hex_nibble(bytes[idx * 2])?;
        let lo = hex_nibble(bytes[idx * 2 + 1])?;
        *dst = (hi << 4) | lo;
    }
    Ok(out)
}

fn hex_nibble(b: u8) -> Result<u8, AgentError> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err(AgentError::Crypto(
            "invalid hex digit in snapshot key".to_owned(),
        )),
    }
}
