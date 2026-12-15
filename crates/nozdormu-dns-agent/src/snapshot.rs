//! Post-quantum `ML-KEM-1024` + `HKDF-SHA384` + `AES-256-GCM` (`aws-lc-rs`) encryption for
//! offline autonomous `dns_snapshot.enc` (`NOZDNSS1`) storage backed by `dns_snapshot.key`
//! (`NOZKEMK1`).

use std::fs;
use std::path::Path;

use aws_lc_rs::aead::{AES_256_GCM, Aad, LessSafeKey, Nonce, UnboundKey};
use aws_lc_rs::hkdf::{HKDF_SHA384, Salt};
use aws_lc_rs::kem::{Ciphertext, DecapsulationKey, EncapsulationKey, ML_KEM_1024};
use aws_lc_rs::rand::{SecureRandom as _, SystemRandom};
use nozdormu_proto::DnsClusterSnapshot;
use zeroize::Zeroizing;

use crate::error::AgentError;
use crate::identity::write_atomic;

/// Magic header for `ML-KEM-1024` master key files (`4744` bytes total).
pub const KEY_MAGIC_V1: &[u8; 8] = b"NOZKEMK1";
const ML_KEM_1024_EK_LEN: usize = 1568;
const ML_KEM_1024_DK_LEN: usize = 3168;
const ML_KEM_1024_CT_LEN: usize = 1568;
/// Total byte length of a serialized `NOZKEMK1` key file (`8 + 1568 + 3168 = 4744`).
pub const KEM_KEY_V1_LEN: usize = KEY_MAGIC_V1.len() + ML_KEM_1024_EK_LEN + ML_KEM_1024_DK_LEN;

/// Magic header for `NOZDNSS1` offline autonomous `DNS` snapshots.
pub const DNS_SNAPSHOT_MAGIC_V1: &[u8; 8] = b"NOZDNSS1";
const SNAPSHOT_HKDF_INFO_V1: &[u8] = b"nozdormu-dns-snapshot-v1";
const HKDF_SALT_LEN: usize = 16;
const NONCE_LEN: usize = 12;
const SNAPSHOT_AAD_LEN: usize = DNS_SNAPSHOT_MAGIC_V1.len() + ML_KEM_1024_CT_LEN + HKDF_SALT_LEN;
const SNAPSHOT_HEADER_LEN: usize = SNAPSHOT_AAD_LEN + NONCE_LEN;

struct KemKeyPair {
    ek: EncapsulationKey,
    dk: DecapsulationKey,
}

/// Post-quantum `ML-KEM-1024` + `HKDF-SHA384` + `AES-256-GCM` cipher backed by `dns_snapshot.key`
/// (`NOZKEMK1`, `0o600`) for sealing/unsealing `dns_snapshot.enc` (`NOZDNSS1`).
pub struct DnsSnapshotCipher {
    kem: KemKeyPair,
    rng: SystemRandom,
}

impl std::fmt::Debug for DnsSnapshotCipher {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DnsSnapshotCipher")
            .field("algorithm", &"ML-KEM-1024+HKDF-SHA384+AES-256-GCM")
            .field("format", &"NOZDNSS1")
            .finish_non_exhaustive()
    }
}

impl DnsSnapshotCipher {
    /// Generates an in-memory ephemeral [`DnsSnapshotCipher`] (primarily for tests).
    ///
    /// # Errors
    ///
    /// Returns [`AgentError::Crypto`] if `ML-KEM-1024` key generation fails.
    pub fn generate() -> Result<Self, AgentError> {
        let kem = generate_kem_keypair()?;
        Ok(Self {
            kem,
            rng: SystemRandom::new(),
        })
    }

    /// Loads `key_path` if present (`NOZKEMK1` `4744`-byte `ML-KEM-1024` keypair), or generates a
    /// fresh `ML-KEM-1024` keypair and persists it atomically as `NOZKEMK1` with `0o600`
    /// permissions.
    ///
    /// # Errors
    ///
    /// Returns [`AgentError`] on I/O, `CSPRNG`, or malformed `NOZKEMK1` key file errors.
    pub fn load_or_generate(key_path: &Path) -> Result<Self, AgentError> {
        if key_path.exists() {
            let raw = Zeroizing::new(fs::read(key_path).map_err(|source| AgentError::IoPath {
                path: key_path.to_path_buf(),
                source,
            })?);
            return Self::from_kem_key_bytes(&raw);
        }

        let kem = generate_kem_keypair()?;
        let encoded = encode_kem_key_v1(&kem.ek, &kem.dk)?;
        write_atomic(key_path, &encoded, true)?;
        Ok(Self {
            kem,
            rng: SystemRandom::new(),
        })
    }

    /// Parses a `NOZKEMK1` (`4744`-byte) `ML-KEM-1024` keypair from raw bytes.
    ///
    /// # Errors
    ///
    /// Returns [`AgentError::Crypto`] if length, magic header, or key bytes are invalid.
    pub fn from_kem_key_bytes(raw: &[u8]) -> Result<Self, AgentError> {
        if raw.len() != KEM_KEY_V1_LEN || &raw[..KEY_MAGIC_V1.len()] != KEY_MAGIC_V1 {
            return Err(AgentError::Crypto(format!(
                "invalid NOZKEMK1 dns_snapshot.key length/header (expected {KEM_KEY_V1_LEN} bytes, got {})",
                raw.len()
            )));
        }
        let ek_start = KEY_MAGIC_V1.len();
        let dk_start = ek_start + ML_KEM_1024_EK_LEN;
        let ek = EncapsulationKey::new(&ML_KEM_1024, &raw[ek_start..dk_start]).map_err(|_| {
            AgentError::Crypto(
                "invalid ML-KEM-1024 encapsulation key in dns_snapshot.key".to_owned(),
            )
        })?;
        let dk = DecapsulationKey::new(&ML_KEM_1024, &raw[dk_start..]).map_err(|_| {
            AgentError::Crypto(
                "invalid ML-KEM-1024 decapsulation key in dns_snapshot.key".to_owned(),
            )
        })?;
        Ok(Self {
            kem: KemKeyPair { ek, dk },
            rng: SystemRandom::new(),
        })
    }

    /// Serializes (`postcard`) and seals `snapshot` in `NOZDNSS1` format:
    /// `b"NOZDNSS1" || kem_ct(1568B) || hkdf_salt(16B) || nonce(12B) || aes_gcm_ciphertext`,
    /// with `AAD = b"NOZDNSS1" || kem_ct || hkdf_salt`.
    ///
    /// # Errors
    ///
    /// Returns [`AgentError`] if serialization, `ML-KEM-1024` encapsulation, `HKDF-SHA384`,
    /// `CSPRNG`, or `AES-256-GCM` sealing fails.
    pub fn seal(&self, snapshot: &DnsClusterSnapshot) -> Result<Vec<u8>, AgentError> {
        let mut plaintext = Zeroizing::new(postcard::to_stdvec(snapshot)?);

        let (kem_ct, shared_secret) = self
            .kem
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
        self.rng
            .fill(&mut nonce_bytes)
            .map_err(|_| AgentError::Crypto("CSPRNG failure generating AEAD nonce".to_owned()))?;

        let dek = derive_dek_v1(shared_secret.as_ref(), &salt_bytes)?;

        let mut out =
            Vec::with_capacity(SNAPSHOT_HEADER_LEN + plaintext.len() + AES_256_GCM.tag_len());
        out.extend_from_slice(DNS_SNAPSHOT_MAGIC_V1);
        out.extend_from_slice(kem_ct.as_ref());
        out.extend_from_slice(&salt_bytes);

        let nonce = Nonce::assume_unique_for_key(nonce_bytes);
        dek.seal_in_place_append_tag(nonce, Aad::from(&out[..SNAPSHOT_AAD_LEN]), &mut *plaintext)
            .map_err(|_| AgentError::Crypto("AES-256-GCM seal failed for NOZDNSS1".to_owned()))?;

        out.extend_from_slice(&nonce_bytes);
        out.extend_from_slice(&plaintext);
        Ok(out)
    }

    /// Decrypts, authenticates, and deserializes a `NOZDNSS1` `dns_snapshot.enc` payload.
    ///
    /// # Errors
    ///
    /// Returns [`AgentError`] if magic header, length, `ML-KEM-1024` decapsulation, `AES-256-GCM`
    /// tag verification, or `postcard` decoding fails.
    pub fn open(&self, blob: &[u8]) -> Result<DnsClusterSnapshot, AgentError> {
        if blob.len() < DNS_SNAPSHOT_MAGIC_V1.len() {
            return Err(AgentError::Crypto(
                "encrypted NOZDNSS1 snapshot payload is truncated".to_owned(),
            ));
        }

        let magic = &blob[..DNS_SNAPSHOT_MAGIC_V1.len()];
        if magic != DNS_SNAPSHOT_MAGIC_V1 {
            return Err(AgentError::Crypto(
                "invalid encrypted DNS snapshot magic header (expected NOZDNSS1)".to_owned(),
            ));
        }

        let min_len = SNAPSHOT_HEADER_LEN + AES_256_GCM.tag_len();
        if blob.len() < min_len {
            return Err(AgentError::Crypto(
                "encrypted NOZDNSS1 snapshot payload is truncated".to_owned(),
            ));
        }

        let kem_ct_start = DNS_SNAPSHOT_MAGIC_V1.len();
        let salt_start = kem_ct_start + ML_KEM_1024_CT_LEN;
        let nonce_start = salt_start + HKDF_SALT_LEN;
        let ct_start = nonce_start + NONCE_LEN;

        let kem_ct = &blob[kem_ct_start..salt_start];
        let salt = &blob[salt_start..nonce_start];
        let nonce_bytes: [u8; NONCE_LEN] = blob[nonce_start..ct_start]
            .try_into()
            .map_err(|_| AgentError::Crypto("invalid snapshot nonce length".to_owned()))?;
        let aad = &blob[..nonce_start];

        let shared_secret = self
            .kem
            .dk
            .decapsulate(Ciphertext::from(kem_ct))
            .map_err(|_| {
                AgentError::Crypto(
                    "ML-KEM-1024 decapsulation failed for dns_snapshot.enc".to_owned(),
                )
            })?;
        let dek = derive_dek_v1(shared_secret.as_ref(), salt)?;

        let mut in_out = Zeroizing::new(blob[ct_start..].to_vec());
        let plaintext = dek
            .open_in_place(
                Nonce::assume_unique_for_key(nonce_bytes),
                Aad::from(aad),
                &mut in_out,
            )
            .map_err(|_| {
                AgentError::Crypto(
                    "AES-256-GCM authentication failed for NOZDNSS1 dns_snapshot.enc".to_owned(),
                )
            })?;
        Ok(postcard::from_bytes(plaintext)?)
    }

    /// Seals and atomically persists `snapshot` to `snapshot_path` (`tmp -> sync_all -> rename`,
    /// `0o600`).
    ///
    /// # Errors
    ///
    /// Returns [`AgentError`] if encryption or filesystem write fails.
    pub fn save_snapshot(
        &self,
        snapshot_path: &Path,
        snapshot: &DnsClusterSnapshot,
    ) -> Result<(), AgentError> {
        let sealed = self.seal(snapshot)?;
        write_atomic(snapshot_path, &sealed, true)
    }

    /// Loads and decrypts `snapshot_path` if it exists; returns `Ok(None)` when missing.
    ///
    /// # Errors
    ///
    /// Returns [`AgentError`] if reading, decrypting, or decoding fails.
    pub fn load_snapshot(
        &self,
        snapshot_path: &Path,
    ) -> Result<Option<DnsClusterSnapshot>, AgentError> {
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

fn derive_dek_v1(shared_secret: &[u8], salt_bytes: &[u8]) -> Result<LessSafeKey, AgentError> {
    let mut dek_bytes = Zeroizing::new([0u8; 32]);
    let prk = Salt::new(HKDF_SHA384, salt_bytes).extract(shared_secret);
    let okm = prk
        .expand(&[SNAPSHOT_HKDF_INFO_V1], &AES_256_GCM)
        .map_err(|_| AgentError::Crypto("HKDF-SHA384 expand failed for snapshot DEK".to_owned()))?;
    okm.fill(&mut *dek_bytes)
        .map_err(|_| AgentError::Crypto("HKDF-SHA384 fill failed for snapshot DEK".to_owned()))?;
    let unbound = UnboundKey::new(&AES_256_GCM, &*dek_bytes)
        .map_err(|_| AgentError::Crypto("failed to initialize AES-256-GCM DEK".to_owned()))?;
    Ok(LessSafeKey::new(unbound))
}
