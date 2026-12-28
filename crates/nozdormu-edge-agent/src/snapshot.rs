//! Post-quantum `ML-KEM-1024` + `HKDF-SHA384` + `AES-256-GCM` (`aws-lc-rs`) encryption for
//! offline autonomous `snapshot.enc` storage.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use aws_lc_rs::aead::{AES_256_GCM, Aad, LessSafeKey, Nonce, UnboundKey};
use aws_lc_rs::hkdf::{HKDF_SHA384, Salt};
use aws_lc_rs::kem::{Ciphertext, DecapsulationKey, EncapsulationKey, ML_KEM_1024};
use aws_lc_rs::rand::{SecureRandom as _, SystemRandom};
use nozdormu_proto::{
    DEFAULT_MAX_FRAME_BYTES, EdgeClusterSnapshot, EdgeClusterSnapshotV2, MAX_AGENT_ENC_FILE_BYTES,
};
use parking_lot::Mutex;
use zeroize::Zeroizing;

use crate::error::AgentError;
use crate::identity::{write_atomic, write_atomic_with_dir_sync};

const SNAPSHOT_SCHEMA: &[u8] = nozdormu_proto::framing::WATCH_CONTENT_TYPE.as_bytes();

fn decode_snapshot<T: serde::de::DeserializeOwned>(plaintext: &[u8]) -> Result<T, AgentError> {
    let payload = plaintext
        .strip_prefix(SNAPSHOT_SCHEMA)
        .ok_or(AgentError::SnapshotSchema)?;
    Ok(postcard::from_bytes(payload)?)
}

const KEY_MAGIC_V1: &[u8; 8] = b"NOZKEMK1";
const KEYRING_MAGIC_V1: &[u8; 8] = b"NOZKEMR1";
const ML_KEM_1024_EK_LEN: usize = 1568;
const ML_KEM_1024_DK_LEN: usize = 3168;
const ML_KEM_1024_CT_LEN: usize = 1568;
const KEM_KEY_V1_LEN: usize = KEY_MAGIC_V1.len() + ML_KEM_1024_EK_LEN + ML_KEM_1024_DK_LEN;

const LEGACY_SNAPSHOT_MAGIC: &[u8; 8] = b"NOZSNAP1";
const LEGACY_SNAPSHOT_AAD: &[u8] = b"nozdormu-edge-snapshot-v1";

const SNAPSHOT_MAGIC_V2: &[u8; 8] = b"NOZSNAP2";
const SNAPSHOT_HKDF_INFO_V2: &[u8] = b"nozdormu-edge-snapshot-v2";
const SNAPSHOT_MAGIC_V3: &[u8; 8] = b"NOZSNAP3";
const SNAPSHOT_HKDF_INFO_V3: &[u8] = b"nozdormu-edge-snapshot-v3";
const HKDF_SALT_LEN: usize = 16;
const NONCE_LEN: usize = 12;
const KEY_ID_LEN: usize = 8;
const SNAPSHOT_V2_AAD_LEN: usize = SNAPSHOT_MAGIC_V2.len() + ML_KEM_1024_CT_LEN + HKDF_SALT_LEN;
const SNAPSHOT_V2_HEADER_LEN: usize = SNAPSHOT_V2_AAD_LEN + NONCE_LEN;
const SNAPSHOT_V3_AAD_LEN: usize =
    SNAPSHOT_MAGIC_V3.len() + KEY_ID_LEN + ML_KEM_1024_CT_LEN + HKDF_SALT_LEN;
const SNAPSHOT_V3_HEADER_LEN: usize = SNAPSHOT_V3_AAD_LEN + NONCE_LEN;

/// Crash/interruption cutpoints for 2-phase key-ring & snapshot persistence (`D2`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PersistCutpoint {
    /// Normal completion without simulated crash/interruption.
    None,
    /// Cutpoint 1: fail right after persisting the new key into `snapshot.keyring`, before writing `snapshot.enc`.
    AfterNewKeyWrittenBeforeSnapshot,
    /// Fail right after staging `snapshot.enc.tmp`, before atomic `rename` to `snapshot.enc`.
    AfterSnapshotWrittenBeforeRename,
    /// Cutpoint 2: fail right after atomic `rename` to `snapshot.enc`, before parent directory `fsync`.
    AfterRenameBeforeDirSync,
    /// Cutpoint 3: fail right after renaming/syncing new `snapshot.enc`, before publishing to runtime memory.
    AfterNewSnapshotRenamedBeforePublish,
    /// Cutpoint 4: fail right after publishing to runtime memory, before `CacheEpochAck` is sent.
    AfterPublishBeforeAck,
    /// Cutpoint 5: fail while garbage-collecting stale keys from `snapshot.keyring`.
    DuringOldKeyGc,
}

struct KemKeyPair {
    key_id: u64,
    ek: EncapsulationKey,
    dk: DecapsulationKey,
}

/// Post-quantum `ML-KEM-1024` + `HKDF-SHA384` + `AES-256-GCM` cipher backed by `snapshot.key`
/// (`0o600`) and optional two-phase `snapshot.keyring` (`NOZKEMR1`) for sealing/unsealing
/// `snapshot.enc`, with backward-compatible decryption of legacy `NOZSNAP1`/`NOZSNAP2` snapshots.
pub struct SnapshotCipher {
    kem: Mutex<Option<KemKeyPair>>,
    keyring: Mutex<BTreeMap<u64, KemKeyPair>>,
    legacy_key: Option<LessSafeKey>,
    pending_key_upgrade: Mutex<Option<PathBuf>>,
    active_key_id: AtomicU64,
    compat_mode: AtomicBool,
    cutpoint_hook: Mutex<PersistCutpoint>,
    rng: SystemRandom,
}

impl std::fmt::Debug for SnapshotCipher {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let algorithm = if self.kem.lock().is_some() {
            "ML-KEM-1024+HKDF-SHA384+AES-256-GCM"
        } else {
            "AES-256-GCM"
        };
        f.debug_struct("SnapshotCipher")
            .field("algorithm", &algorithm)
            .field("has_legacy_key", &self.legacy_key.is_some())
            .field("active_key_id", &self.active_key_id.load(Ordering::Relaxed))
            .field("compat_mode", &self.compat_mode.load(Ordering::Relaxed))
            .finish_non_exhaustive()
    }
}

impl SnapshotCipher {
    /// Sets an injectable crash/interruption cutpoint for testing (`D2`).
    pub fn set_cutpoint_hook(&self, cutpoint: PersistCutpoint) {
        *self.cutpoint_hook.lock() = cutpoint;
    }

    /// Checks and consumes an injected cutpoint hook if it matches `stage`.
    ///
    /// # Errors
    ///
    /// Returns [`AgentError::Config`] when `stage` matches the active cutpoint hook.
    pub fn check_cutpoint(&self, stage: PersistCutpoint) -> Result<(), AgentError> {
        if stage == PersistCutpoint::None {
            return Ok(());
        }
        let mut guard = self.cutpoint_hook.lock();
        if *guard == stage {
            *guard = PersistCutpoint::None;
            return Err(AgentError::Config(format!(
                "injected crash cutpoint: {stage:?}"
            )));
        }
        Ok(())
    }

    /// Sets `O <-> A'` compatibility mode (`D3`): while `true`, persisted snapshots use `O`'s
    /// `NOZSNAP2` format unless a non-zero `cache_epoch` forces `NOZSNAP3`.
    pub fn set_compat_mode(&self, compat: bool) {
        self.compat_mode.store(compat, Ordering::Release);
    }

    /// Returns whether `O <-> A'` compatibility mode is currently enabled.
    #[must_use]
    pub fn is_compat_mode(&self) -> bool {
        self.compat_mode.load(Ordering::Acquire)
    }

    /// Returns the currently active KEM `key_id`.
    #[must_use]
    pub fn active_key_id(&self) -> u64 {
        self.active_key_id.load(Ordering::Acquire)
    }

    /// Returns the sorted list of KEM `key_id`s currently loaded in the key ring.
    #[must_use]
    pub fn ring_key_ids(&self) -> Vec<u64> {
        self.keyring.lock().keys().copied().collect()
    }

    /// Constructs a legacy-compatible [`SnapshotCipher`] from a raw 32-byte `AES-256-GCM` key.
    ///
    /// # Errors
    ///
    /// Returns [`AgentError::Crypto`] if key setup fails.
    pub fn from_raw_key(raw_key: &[u8; 32]) -> Result<Self, AgentError> {
        let legacy_key = build_aes_key(raw_key, "failed to initialize AES-256-GCM key")?;
        Ok(Self {
            kem: Mutex::new(None),
            keyring: Mutex::new(BTreeMap::new()),
            legacy_key: Some(legacy_key),
            pending_key_upgrade: Mutex::new(None),
            active_key_id: AtomicU64::new(0),
            compat_mode: AtomicBool::new(true),
            cutpoint_hook: Mutex::new(PersistCutpoint::None),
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
                let mut cipher = Self::parse_kem_key_v1(&raw)?;
                cipher.load_keyring_if_exists(&keyring_path_for(key_path))?;
                return Ok(cipher);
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
            let kem = generate_kem_keypair(1)?;
            return Ok(Self {
                kem: Mutex::new(Some(kem)),
                keyring: Mutex::new(BTreeMap::new()),
                legacy_key: Some(legacy_key),
                pending_key_upgrade: Mutex::new(Some(key_path.to_path_buf())),
                active_key_id: AtomicU64::new(1),
                compat_mode: AtomicBool::new(true),
                cutpoint_hook: Mutex::new(PersistCutpoint::None),
                rng: SystemRandom::new(),
            });
        }

        let ring_path = keyring_path_for(key_path);
        if ring_path.exists() {
            let mut empty = Self {
                kem: Mutex::new(None),
                keyring: Mutex::new(BTreeMap::new()),
                legacy_key: None,
                pending_key_upgrade: Mutex::new(None),
                active_key_id: AtomicU64::new(0),
                compat_mode: AtomicBool::new(true),
                cutpoint_hook: Mutex::new(PersistCutpoint::None),
                rng: SystemRandom::new(),
            };
            empty.load_keyring_if_exists(&ring_path)?;
            if empty.kem.lock().is_some() {
                return Ok(empty);
            }
        }

        let kem = generate_kem_keypair(1)?;
        let encoded = encode_kem_key_v1(&kem.ek, &kem.dk)?;
        write_atomic(key_path, &encoded, true)?;
        let mut ring = BTreeMap::new();
        ring.insert(1, clone_kem_pair(&kem)?);
        let cipher = Self {
            kem: Mutex::new(Some(kem)),
            keyring: Mutex::new(ring),
            legacy_key: None,
            pending_key_upgrade: Mutex::new(None),
            active_key_id: AtomicU64::new(1),
            compat_mode: AtomicBool::new(true),
            cutpoint_hook: Mutex::new(PersistCutpoint::None),
            rng: SystemRandom::new(),
        };
        Ok(cipher)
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
        let pair = KemKeyPair { key_id: 1, ek, dk };
        let mut ring = BTreeMap::new();
        ring.insert(1, clone_kem_pair(&pair)?);
        Ok(Self {
            kem: Mutex::new(Some(pair)),
            keyring: Mutex::new(ring),
            legacy_key: None,
            pending_key_upgrade: Mutex::new(None),
            active_key_id: AtomicU64::new(1),
            compat_mode: AtomicBool::new(true),
            cutpoint_hook: Mutex::new(PersistCutpoint::None),
            rng: SystemRandom::new(),
        })
    }

    fn load_keyring_if_exists(&mut self, ring_path: &Path) -> Result<(), AgentError> {
        if !ring_path.is_file() {
            return Ok(());
        }
        let raw = Zeroizing::new(fs::read(ring_path).map_err(|source| AgentError::IoPath {
            path: ring_path.to_path_buf(),
            source,
        })?);
        if raw.len() < KEYRING_MAGIC_V1.len() + 12
            || &raw[..KEYRING_MAGIC_V1.len()] != KEYRING_MAGIC_V1
        {
            return Err(AgentError::Crypto(
                "invalid NOZKEMR1 edge snapshot keyring header".to_owned(),
            ));
        }
        let mut off = KEYRING_MAGIC_V1.len();
        let active_id = u64::from_le_bytes(
            raw[off..off + 8]
                .try_into()
                .map_err(|_| AgentError::Crypto("truncated keyring active_id".to_owned()))?,
        );
        off += 8;
        let count = u32::from_le_bytes(
            raw[off..off + 4]
                .try_into()
                .map_err(|_| AgentError::Crypto("truncated keyring count".to_owned()))?,
        ) as usize;
        off += 4;
        let entry_len = 8 + ML_KEM_1024_EK_LEN + ML_KEM_1024_DK_LEN;
        if raw.len() != off + count * entry_len {
            return Err(AgentError::Crypto(
                "truncated NOZKEMR1 edge snapshot keyring payload".to_owned(),
            ));
        }
        let mut ring = self.keyring.lock();
        for _ in 0..count {
            let key_id = u64::from_le_bytes(
                raw[off..off + 8]
                    .try_into()
                    .map_err(|_| AgentError::Crypto("truncated ring key_id".to_owned()))?,
            );
            off += 8;
            let ek = EncapsulationKey::new(&ML_KEM_1024, &raw[off..off + ML_KEM_1024_EK_LEN])
                .map_err(|_| AgentError::Crypto("invalid EK in keyring".to_owned()))?;
            off += ML_KEM_1024_EK_LEN;
            let dk = DecapsulationKey::new(&ML_KEM_1024, &raw[off..off + ML_KEM_1024_DK_LEN])
                .map_err(|_| AgentError::Crypto("invalid DK in keyring".to_owned()))?;
            off += ML_KEM_1024_DK_LEN;
            ring.insert(key_id, KemKeyPair { key_id, ek, dk });
        }
        if let Some(active) = ring.get(&active_id) {
            *self.kem.lock() = Some(clone_kem_pair(active)?);
            self.active_key_id.store(active_id, Ordering::Release);
        }
        Ok(())
    }

    fn persist_keyring(&self, key_path: &Path, active_id: u64) -> Result<(), AgentError> {
        let ring = self.keyring.lock();
        let entry_len = 8 + ML_KEM_1024_EK_LEN + ML_KEM_1024_DK_LEN;
        let mut out = Zeroizing::new(Vec::with_capacity(
            KEYRING_MAGIC_V1.len() + 12 + ring.len() * entry_len,
        ));
        out.extend_from_slice(KEYRING_MAGIC_V1);
        out.extend_from_slice(&active_id.to_le_bytes());
        let count = u32::try_from(ring.len())
            .map_err(|_| AgentError::Crypto("keyring size exceeds u32".to_owned()))?;
        out.extend_from_slice(&count.to_le_bytes());
        for (&id, pair) in &*ring {
            let ek_bytes = pair
                .ek
                .key_bytes()
                .map_err(|_| AgentError::Crypto("failed to serialize ring EK".to_owned()))?;
            let dk_bytes = pair
                .dk
                .key_bytes()
                .map_err(|_| AgentError::Crypto("failed to serialize ring DK".to_owned()))?;
            out.extend_from_slice(&id.to_le_bytes());
            out.extend_from_slice(ek_bytes.as_ref());
            out.extend_from_slice(dk_bytes.as_ref());
        }
        write_atomic(&keyring_path_for(key_path), &out, true)
    }

    fn commit_pending_key_upgrade(&self) -> Result<(), AgentError> {
        let mut guard = self.pending_key_upgrade.lock();
        let Some(key_path) = guard.as_ref() else {
            return Ok(());
        };
        let encoded = {
            let kem_guard = self.kem.lock();
            let Some(kem) = kem_guard.as_ref() else {
                return Ok(());
            };
            encode_kem_key_v1(&kem.ek, &kem.dk)?
        };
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
        let mut plaintext =
            Zeroizing::new(postcard::to_extend(snapshot, SNAPSHOT_SCHEMA.to_vec())?);
        if plaintext.len() > DEFAULT_MAX_FRAME_BYTES {
            return Err(AgentError::Config(
                "serialized edge snapshot exceeds the frame payload limit".into(),
            ));
        }

        let kem_opt = {
            let guard = self.kem.lock();
            guard.as_ref().map(clone_kem_pair).transpose()?
        };
        if let Some(kem) = kem_opt {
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

            let dek = derive_dek(shared_secret.as_ref(), &salt_bytes, SNAPSHOT_HKDF_INFO_V2)?;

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
            if out.len() > MAX_AGENT_ENC_FILE_BYTES {
                return Err(AgentError::Config(
                    "sealed snapshot.enc exceeds MAX_AGENT_ENC_FILE_BYTES (64 MiB)".into(),
                ));
            }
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
        if out.len() > MAX_AGENT_ENC_FILE_BYTES {
            return Err(AgentError::Config(
                "sealed snapshot.enc exceeds MAX_AGENT_ENC_FILE_BYTES (64 MiB)".into(),
            ));
        }
        Ok(out)
    }

    /// Seals an [`EdgeClusterSnapshotV2`] (`NOZSNAP3` post-`migration_committed`, or `NOZSNAP2`
    /// while `compat_mode` is active and `cache_epoch == 0`).
    ///
    /// # Errors
    ///
    /// Returns [`AgentError`] if serialization, encryption, or `MAX_AGENT_ENC_FILE_BYTES` fails.
    pub fn seal_v2(&self, snap: &EdgeClusterSnapshotV2) -> Result<Vec<u8>, AgentError> {
        if self.compat_mode.load(Ordering::Acquire)
            && snap.cache_epoch == 0
            && snap.earliest_valid_cache_epoch == 0
        {
            return self.seal(&snap.snapshot);
        }
        let mut plaintext = Zeroizing::new(postcard::to_extend(snap, SNAPSHOT_SCHEMA.to_vec())?);
        let kem_opt = {
            let guard = self.kem.lock();
            guard.as_ref().map(clone_kem_pair).transpose()?
        };
        let Some(kem) = kem_opt else {
            return self.seal(&snap.snapshot);
        };
        let (kem_ct, shared_secret) = kem
            .ek
            .encapsulate()
            .map_err(|_| AgentError::Crypto("ML-KEM-1024 encapsulation failed".to_owned()))?;
        let mut salt_bytes = [0u8; HKDF_SALT_LEN];
        self.rng
            .fill(&mut salt_bytes)
            .map_err(|_| AgentError::Crypto("CSPRNG failure generating HKDF salt".to_owned()))?;
        let mut nonce_bytes = [0u8; NONCE_LEN];
        self.rng
            .fill(&mut nonce_bytes)
            .map_err(|_| AgentError::Crypto("CSPRNG failure generating AEAD nonce".to_owned()))?;
        let dek = derive_dek(shared_secret.as_ref(), &salt_bytes, SNAPSHOT_HKDF_INFO_V3)?;

        let mut out =
            Vec::with_capacity(SNAPSHOT_V3_HEADER_LEN + plaintext.len() + AES_256_GCM.tag_len());
        out.extend_from_slice(SNAPSHOT_MAGIC_V3);
        out.extend_from_slice(&kem.key_id.to_le_bytes());
        out.extend_from_slice(kem_ct.as_ref());
        out.extend_from_slice(&salt_bytes);
        let nonce = Nonce::assume_unique_for_key(nonce_bytes);
        dek.seal_in_place_append_tag(
            nonce,
            Aad::from(&out[..SNAPSHOT_V3_AAD_LEN]),
            &mut *plaintext,
        )
        .map_err(|_| AgentError::Crypto("AES-256-GCM seal failed for NOZSNAP3".to_owned()))?;
        out.extend_from_slice(&nonce_bytes);
        out.extend_from_slice(&plaintext);
        if out.len() > MAX_AGENT_ENC_FILE_BYTES {
            return Err(AgentError::Config(
                "sealed NOZSNAP3 snapshot.enc exceeds MAX_AGENT_ENC_FILE_BYTES (64 MiB)".into(),
            ));
        }
        Ok(out)
    }

    /// Decrypts `NOZSNAP3`, `NOZSNAP2`, or `NOZSNAP1` into [`EdgeClusterSnapshotV2`].
    ///
    /// # Errors
    ///
    /// Returns [`AgentError`] if magic, key lookup, AEAD verification, or decoding fails.
    pub fn open_v2(&self, blob: &[u8]) -> Result<EdgeClusterSnapshotV2, AgentError> {
        if blob.len() < SNAPSHOT_MAGIC_V2.len() {
            return Err(AgentError::Crypto(
                "encrypted snapshot payload is truncated".to_owned(),
            ));
        }
        let magic = &blob[..8];
        if magic == SNAPSHOT_MAGIC_V3 {
            let min_len = SNAPSHOT_V3_HEADER_LEN + AES_256_GCM.tag_len();
            if blob.len() < min_len {
                return Err(AgentError::Crypto(
                    "encrypted NOZSNAP3 snapshot payload is truncated".to_owned(),
                ));
            }
            let key_id_start = 8;
            let kem_ct_start = key_id_start + KEY_ID_LEN;
            let salt_start = kem_ct_start + ML_KEM_1024_CT_LEN;
            let nonce_start = salt_start + HKDF_SALT_LEN;
            let ct_start = nonce_start + NONCE_LEN;
            let key_id = u64::from_le_bytes(
                blob[key_id_start..kem_ct_start]
                    .try_into()
                    .map_err(|_| AgentError::Crypto("invalid NOZSNAP3 key_id".to_owned()))?,
            );
            let kem_ct = &blob[kem_ct_start..salt_start];
            let salt = &blob[salt_start..nonce_start];
            let nonce_bytes: [u8; NONCE_LEN] = blob[nonce_start..ct_start]
                .try_into()
                .map_err(|_| AgentError::Crypto("invalid snapshot nonce length".to_owned()))?;
            let aad = &blob[..nonce_start];

            let dk_bytes_opt =
                {
                    let ring = self.keyring.lock();
                    if let Some(pair) = ring.get(&key_id) {
                        Some(pair.dk.key_bytes().map_err(|_| {
                            AgentError::Crypto("ring dk serialize error".to_owned())
                        })?)
                    } else {
                        let cur = self.kem.lock();
                        cur.as_ref()
                            .filter(|p| p.key_id == key_id)
                            .map(|p| {
                                p.dk.key_bytes().map_err(|_| {
                                    AgentError::Crypto("kem dk serialize error".to_owned())
                                })
                            })
                            .transpose()?
                    }
                };
            let Some(dk_bytes) = dk_bytes_opt else {
                return Err(AgentError::Crypto(format!(
                    "NOZSNAP3 snapshot references unknown key_id {key_id}"
                )));
            };
            let dk = DecapsulationKey::new(&ML_KEM_1024, dk_bytes.as_ref())
                .map_err(|_| AgentError::Crypto("failed reconstructing DK".to_owned()))?;
            let shared_secret = dk.decapsulate(Ciphertext::from(kem_ct)).map_err(|_| {
                AgentError::Crypto("ML-KEM-1024 decapsulation failed for NOZSNAP3".to_owned())
            })?;
            let dek = derive_dek(shared_secret.as_ref(), salt, SNAPSHOT_HKDF_INFO_V3)?;
            let mut in_out = Zeroizing::new(blob[ct_start..].to_vec());
            let plaintext = dek
                .open_in_place(
                    Nonce::assume_unique_for_key(nonce_bytes),
                    Aad::from(aad),
                    &mut in_out,
                )
                .map_err(|_| {
                    AgentError::Crypto(
                        "AES-256-GCM authentication failed for NOZSNAP3 snapshot.enc".to_owned(),
                    )
                })?;
            return decode_snapshot(plaintext);
        }

        let snap = self.open(blob)?;
        Ok(EdgeClusterSnapshotV2 {
            cache_epoch: 0,
            earliest_valid_cache_epoch: 0,
            snapshot: snap,
        })
    }

    /// Decrypts, authenticates, and deserializes a `NOZSNAP3`, `NOZSNAP2`, or legacy `NOZSNAP1`
    /// `snapshot.enc` payload into [`EdgeClusterSnapshot`].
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
        if magic == SNAPSHOT_MAGIC_V3 {
            return Ok(self.open_v2(blob)?.snapshot);
        }
        if magic == SNAPSHOT_MAGIC_V2 {
            let min_len = SNAPSHOT_V2_HEADER_LEN + AES_256_GCM.tag_len();
            if blob.len() < min_len {
                return Err(AgentError::Crypto(
                    "encrypted NOZSNAP2 snapshot payload is truncated".to_owned(),
                ));
            }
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

            let candidates: Vec<_> = {
                let mut list = Vec::new();
                if let Some(cur) = self.kem.lock().as_ref()
                    && let Ok(b) = cur.dk.key_bytes()
                {
                    list.push(b);
                }
                for pair in self.keyring.lock().values() {
                    if let Ok(b) = pair.dk.key_bytes() {
                        list.push(b);
                    }
                }
                list
            };
            if candidates.is_empty() {
                return Err(AgentError::Crypto(
                    "NOZSNAP2 snapshot requires an ML-KEM-1024 snapshot key".to_owned(),
                ));
            }
            for dk_bytes in candidates {
                let Ok(dk) = DecapsulationKey::new(&ML_KEM_1024, dk_bytes.as_ref()) else {
                    continue;
                };
                let Ok(shared_secret) = dk.decapsulate(Ciphertext::from(kem_ct)) else {
                    continue;
                };
                let dek = derive_dek(shared_secret.as_ref(), salt, SNAPSHOT_HKDF_INFO_V2)?;
                let mut in_out = Zeroizing::new(blob[ct_start..].to_vec());
                if let Ok(plaintext) = dek.open_in_place(
                    Nonce::assume_unique_for_key(nonce_bytes),
                    Aad::from(aad),
                    &mut in_out,
                ) {
                    return decode_snapshot(plaintext);
                }
            }
            return Err(AgentError::Crypto(
                "AES-256-GCM authentication failed for NOZSNAP2 snapshot.enc".to_owned(),
            ));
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
            return decode_snapshot(plaintext);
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

    /// Seals and atomically persists an [`EdgeClusterSnapshotV2`] to `snapshot_path`.
    ///
    /// # Errors
    ///
    /// Returns [`AgentError`] if encryption or filesystem write fails.
    pub fn save_snapshot_v2(
        &self,
        snapshot_path: &Path,
        snapshot: &EdgeClusterSnapshotV2,
    ) -> Result<(), AgentError> {
        let sealed = self.seal_v2(snapshot)?;
        write_atomic(snapshot_path, &sealed, true)?;
        self.commit_pending_key_upgrade()?;
        Ok(())
    }

    /// Executes a 2-phase key rotation + snapshot persistence commit with injectable cutpoint
    /// testing support (`D2`: retains rollback-referenced keys across all 5 cutpoints).
    ///
    /// # Errors
    ///
    /// Returns [`AgentError`] on crypto/I/O failures or injected cutpoint aborts.
    pub fn rotate_key_and_save_snapshot_v2(
        &self,
        key_path: &Path,
        snapshot_path: &Path,
        snapshot: &EdgeClusterSnapshotV2,
        cutpoint: PersistCutpoint,
    ) -> Result<(), AgentError> {
        let prev_active = self.active_key_id.load(Ordering::Acquire);
        let next_id = {
            let ring = self.keyring.lock();
            ring.keys()
                .next_back()
                .copied()
                .unwrap_or(prev_active)
                .saturating_add(1)
        };
        let new_pair = generate_kem_keypair(next_id)?;
        {
            let mut ring = self.keyring.lock();
            ring.insert(next_id, clone_kem_pair(&new_pair)?);
        }
        // Phase 1: write keyring keeping BOTH old active key and new key on disk!
        self.persist_keyring(key_path, prev_active)?;
        if cutpoint == PersistCutpoint::AfterNewKeyWrittenBeforeSnapshot {
            return Err(AgentError::Config(
                "injected crash cutpoint: after new key written before snapshot".into(),
            ));
        }

        // Phase 2: seal snapshot with new key, write tmp + fsync, then rename.
        {
            let mut kem_guard = self.kem.lock();
            *kem_guard = Some(clone_kem_pair(&new_pair)?);
            self.active_key_id.store(next_id, Ordering::Release);
        }
        let sealed = self.seal_v2(snapshot)?;
        if cutpoint == PersistCutpoint::AfterSnapshotWrittenBeforeRename {
            let tmp_path = snapshot_path.with_extension("enc.tmp");
            write_atomic(&tmp_path, &sealed, true)?;
            return Err(AgentError::Config(
                "injected crash cutpoint: after snapshot written before rename".into(),
            ));
        }
        if cutpoint == PersistCutpoint::AfterRenameBeforeDirSync {
            write_atomic_with_dir_sync(snapshot_path, &sealed, true, false)?;
            return Err(AgentError::Config(
                "injected crash cutpoint: after rename before dir sync".into(),
            ));
        }
        write_atomic(snapshot_path, &sealed, true)?;
        let encoded_active = encode_kem_key_v1(&new_pair.ek, &new_pair.dk)?;
        write_atomic(key_path, &encoded_active, true)?;
        self.persist_keyring(key_path, next_id)?;
        if cutpoint == PersistCutpoint::AfterNewSnapshotRenamedBeforePublish {
            return Err(AgentError::Config(
                "injected crash cutpoint: after new snapshot renamed before publish".into(),
            ));
        }
        if cutpoint == PersistCutpoint::AfterPublishBeforeAck {
            return Err(AgentError::Config(
                "injected crash cutpoint: after publish before ack".into(),
            ));
        }

        if cutpoint == PersistCutpoint::DuringOldKeyGc {
            return Err(AgentError::Config(
                "injected crash cutpoint: during old key gc".into(),
            ));
        }
        Ok(())
    }

    /// Garbage-collects stale KEM keys from `snapshot.keyring`, always preserving the active key
    /// and any IDs listed in `retained_key_ids`.
    ///
    /// # Errors
    ///
    /// Returns [`AgentError`] if persisting the compacted keyring fails.
    pub fn gc_old_keys(&self, key_path: &Path, retained_key_ids: &[u64]) -> Result<(), AgentError> {
        let active_id = self.active_key_id.load(Ordering::Acquire);
        {
            let mut ring = self.keyring.lock();
            ring.retain(|id, _| *id == active_id || retained_key_ids.contains(id));
        }
        self.persist_keyring(key_path, active_id)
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

    /// Loads and decrypts `snapshot_path` into [`EdgeClusterSnapshotV2`].
    ///
    /// # Errors
    ///
    /// Returns [`AgentError`] if reading, decrypting, or decoding fails.
    pub fn load_snapshot_v2(
        &self,
        snapshot_path: &Path,
    ) -> Result<Option<EdgeClusterSnapshotV2>, AgentError> {
        if !snapshot_path.is_file() {
            return Ok(None);
        }
        let blob = fs::read(snapshot_path).map_err(|source| AgentError::IoPath {
            path: snapshot_path.to_path_buf(),
            source,
        })?;
        self.open_v2(&blob).map(Some)
    }
}

fn keyring_path_for(key_path: &Path) -> PathBuf {
    let mut name = key_path.as_os_str().to_os_string();
    name.push(".ring");
    PathBuf::from(name)
}

fn clone_kem_pair(pair: &KemKeyPair) -> Result<KemKeyPair, AgentError> {
    let ek_bytes = pair
        .ek
        .key_bytes()
        .map_err(|_| AgentError::Crypto("failed cloning ML-KEM EK".to_owned()))?;
    let dk_bytes = pair
        .dk
        .key_bytes()
        .map_err(|_| AgentError::Crypto("failed cloning ML-KEM DK".to_owned()))?;
    let ek = EncapsulationKey::new(&ML_KEM_1024, ek_bytes.as_ref())
        .map_err(|_| AgentError::Crypto("invalid EK bytes during clone".to_owned()))?;
    let dk = DecapsulationKey::new(&ML_KEM_1024, dk_bytes.as_ref())
        .map_err(|_| AgentError::Crypto("invalid DK bytes during clone".to_owned()))?;
    Ok(KemKeyPair {
        key_id: pair.key_id,
        ek,
        dk,
    })
}

fn generate_kem_keypair(key_id: u64) -> Result<KemKeyPair, AgentError> {
    let dk = DecapsulationKey::generate(&ML_KEM_1024)
        .map_err(|_| AgentError::Crypto("ML-KEM-1024 key generation failed".to_owned()))?;
    let ek = dk
        .encapsulation_key()
        .map_err(|_| AgentError::Crypto("ML-KEM-1024 public key extraction failed".to_owned()))?;
    Ok(KemKeyPair { key_id, ek, dk })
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

fn derive_dek(
    shared_secret: &[u8],
    salt_bytes: &[u8],
    info: &[u8],
) -> Result<LessSafeKey, AgentError> {
    let mut dek_bytes = Zeroizing::new([0u8; 32]);
    let prk = Salt::new(HKDF_SHA384, salt_bytes).extract(shared_secret);
    let context = [info];
    let okm = prk
        .expand(&context, &AES_256_GCM)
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
