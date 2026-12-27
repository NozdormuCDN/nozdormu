//! Post-quantum `ML-KEM-1024` + `HKDF-SHA384` + `AES-256-GCM` (`aws-lc-rs`) encryption for
//! offline autonomous `dns_snapshot.enc` (`NOZDNSS1` / `NOZDNSS2`) storage backed by
//! `dns_snapshot.key` (`NOZKEMK1`) and two-phase key ring (`dns_snapshot.keyring`).

use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use aws_lc_rs::aead::{AES_256_GCM, Aad, LessSafeKey, Nonce, UnboundKey};
use aws_lc_rs::hkdf::{HKDF_SHA384, Salt};
use aws_lc_rs::kem::{Ciphertext, DecapsulationKey, EncapsulationKey, ML_KEM_1024};
use aws_lc_rs::rand::{SecureRandom as _, SystemRandom};
use nozdormu_proto::{DnsClusterSnapshot, DnsClusterSnapshotV2, MAX_AGENT_ENC_FILE_BYTES};
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::error::AgentError;
use crate::identity::{sync_parent_dir, write_atomic};

/// Magic header for `ML-KEM-1024` master key files (`4744` bytes total).
pub const KEY_MAGIC_V1: &[u8; 8] = b"NOZKEMK1";
const ML_KEM_1024_EK_LEN: usize = 1568;
const ML_KEM_1024_DK_LEN: usize = 3168;
const ML_KEM_1024_CT_LEN: usize = 1568;
/// Total byte length of a serialized `NOZKEMK1` key file (`8 + 1568 + 3168 = 4744`).
pub const KEM_KEY_V1_LEN: usize = KEY_MAGIC_V1.len() + ML_KEM_1024_EK_LEN + ML_KEM_1024_DK_LEN;

/// Magic header for `NOZDNSS1` offline autonomous `DNS` snapshots (`O`-compatible).
pub const DNS_SNAPSHOT_MAGIC_V1: &[u8; 8] = b"NOZDNSS1";
/// Magic header for `NOZDNSS2` epoch/key-id aware `DNS` snapshots (post-`migration_committed`).
pub const DNS_SNAPSHOT_MAGIC_V2: &[u8; 8] = b"NOZDNSS2";
const KEYRING_MAGIC_V1: &[u8; 8] = b"NOZKEMR1";
const SNAPSHOT_HKDF_INFO_V1: &[u8] = b"nozdormu-dns-snapshot-v1";
const SNAPSHOT_HKDF_INFO_V2: &[u8] = b"nozdormu-dns-snapshot-v2";
const HKDF_SALT_LEN: usize = 16;
const NONCE_LEN: usize = 12;
const SNAPSHOT_AAD_LEN: usize = DNS_SNAPSHOT_MAGIC_V1.len() + ML_KEM_1024_CT_LEN + HKDF_SALT_LEN;
const SNAPSHOT_HEADER_LEN: usize = SNAPSHOT_AAD_LEN + NONCE_LEN;
const SNAPSHOT_V2_META_LEN: usize = 24;
const SNAPSHOT_V2_AAD_LEN: usize =
    DNS_SNAPSHOT_MAGIC_V2.len() + SNAPSHOT_V2_META_LEN + ML_KEM_1024_CT_LEN + HKDF_SALT_LEN;
const SNAPSHOT_V2_HEADER_LEN: usize = SNAPSHOT_V2_AAD_LEN + NONCE_LEN;

/// Five deterministic persistence cutpoints (`D2.3`) for 2-phase key-ring & snapshot commit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PersistCutpoint {
    /// Cutpoint 1: after key-ring file+dir `fsync`, before snapshot `rename`.
    AfterKeyRingBeforeRename,
    /// Cutpoint 2: after snapshot `rename`, before snapshot parent dir `fsync`.
    AfterRenameBeforeDirSync,
    /// Cutpoint 3: after snapshot dir `fsync`, before in-memory publish.
    AfterDirSyncBeforePublish,
    /// Cutpoint 4: after in-memory publish, before `WatchHub` ACK.
    AfterPublishBeforeAck,
    /// Cutpoint 5: during old-key GC atomic ring replace.
    DuringKeyGcReplace,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PersistedKeyEntry {
    key_id: u64,
    kem_bytes: Vec<u8>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PersistedKeyRing {
    active_key_id: u64,
    entries: Vec<PersistedKeyEntry>,
}

struct KemKeyPair {
    key_id: u64,
    ek: EncapsulationKey,
    dk: DecapsulationKey,
    raw_bytes: Zeroizing<Vec<u8>>,
}

type CutpointHook = Box<dyn Fn(PersistCutpoint) -> Result<(), AgentError> + Send + Sync>;

/// Post-quantum `ML-KEM-1024` + `HKDF-SHA384` + `AES-256-GCM` cipher backed by `dns_snapshot.key`
/// (`NOZKEMK1`, `0o600`) and `dns_snapshot.keyring` for sealing/unsealing `dns_snapshot.enc`
/// (`NOZDNSS1` / `NOZDNSS2`).
pub struct DnsSnapshotCipher {
    kem: Mutex<KemKeyPair>,
    ring: Mutex<Vec<KemKeyPair>>,
    key_path: Mutex<Option<PathBuf>>,
    compat_mode: AtomicBool,
    active_epoch: AtomicU64,
    cutpoint_hook: Mutex<Option<CutpointHook>>,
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
        let kem = generate_kem_keypair(1)?;
        let clone_pair = parse_kem_pair(1, &kem.raw_bytes)?;
        Ok(Self {
            kem: Mutex::new(kem),
            ring: Mutex::new(vec![clone_pair]),
            key_path: Mutex::new(None),
            compat_mode: AtomicBool::new(true),
            active_epoch: AtomicU64::new(1),
            cutpoint_hook: Mutex::new(None),
            rng: SystemRandom::new(),
        })
    }

    /// Loads `key_path` (and optional companion `dns_snapshot.keyring`) if present, or generates
    /// a fresh `ML-KEM-1024` keypair and persists it atomically as `NOZKEMK1` with `0o600`
    /// permissions (`file fsync + dir fsync`).
    ///
    /// # Errors
    ///
    /// Returns [`AgentError`] on I/O, `CSPRNG`, or malformed `NOZKEMK1` key file errors.
    pub fn load_or_generate(key_path: &Path) -> Result<Self, AgentError> {
        let keyring_path = keyring_path_for(key_path);
        let mut ring_entries: Vec<KemKeyPair> = Vec::new();
        let mut active_id_from_ring = None;

        if keyring_path.is_file()
            && let Ok(parsed) = load_keyring_file(&keyring_path)
        {
            active_id_from_ring = Some(parsed.active_key_id);
            for entry in parsed.entries {
                if let Ok(pair) = parse_kem_pair(entry.key_id, &entry.kem_bytes) {
                    ring_entries.push(pair);
                }
            }
        }

        if key_path.exists() {
            let raw = Zeroizing::new(fs::read(key_path).map_err(|source| AgentError::IoPath {
                path: key_path.to_path_buf(),
                source,
            })?);
            let primary = if let Some(active_id) = active_id_from_ring
                && let Some(idx) = ring_entries.iter().position(|k| k.key_id == active_id)
            {
                let chosen = &ring_entries[idx];
                if chosen.raw_bytes.as_slice() == raw.as_slice() {
                    parse_kem_pair(active_id, &raw)?
                } else {
                    let p = parse_kem_pair(active_id.saturating_add(1).max(1), &raw)?;
                    ring_entries.push(parse_kem_pair(p.key_id, &raw)?);
                    p
                }
            } else {
                let p = parse_kem_pair(1, &raw)?;
                if !ring_entries.iter().any(|k| k.key_id == 1) {
                    ring_entries.push(parse_kem_pair(1, &raw)?);
                }
                p
            };

            return Ok(Self {
                kem: Mutex::new(primary),
                ring: Mutex::new(ring_entries),
                key_path: Mutex::new(Some(key_path.to_path_buf())),
                compat_mode: AtomicBool::new(true),
                active_epoch: AtomicU64::new(1),
                cutpoint_hook: Mutex::new(None),
                rng: SystemRandom::new(),
            });
        }

        let kem = generate_kem_keypair(1)?;
        write_atomic(key_path, &kem.raw_bytes, true)?;
        let clone_pair = parse_kem_pair(1, &kem.raw_bytes)?;
        Ok(Self {
            kem: Mutex::new(kem),
            ring: Mutex::new(vec![clone_pair]),
            key_path: Mutex::new(Some(key_path.to_path_buf())),
            compat_mode: AtomicBool::new(true),
            active_epoch: AtomicU64::new(1),
            cutpoint_hook: Mutex::new(None),
            rng: SystemRandom::new(),
        })
    }

    /// Parses a `NOZKEMK1` (`4744`-byte) `ML-KEM-1024` keypair from raw bytes.
    ///
    /// # Errors
    ///
    /// Returns [`AgentError::Crypto`] if length, magic header, or key bytes are invalid.
    pub fn from_kem_key_bytes(raw: &[u8]) -> Result<Self, AgentError> {
        let kem = parse_kem_pair(1, raw)?;
        let clone_pair = parse_kem_pair(1, raw)?;
        Ok(Self {
            kem: Mutex::new(kem),
            ring: Mutex::new(vec![clone_pair]),
            key_path: Mutex::new(None),
            compat_mode: AtomicBool::new(true),
            active_epoch: AtomicU64::new(1),
            cutpoint_hook: Mutex::new(None),
            rng: SystemRandom::new(),
        })
    }

    /// Enables or disables `D3` `O`-compatible mode (`true` = `NOZDNSS1`, `false` = `NOZDNSS2`).
    pub fn set_compat_mode(&self, compat: bool) {
        self.compat_mode.store(compat, Ordering::Release);
    }

    /// Returns whether `D3` `O`-compatible mode is currently active.
    #[must_use]
    pub fn is_compat_mode(&self) -> bool {
        self.compat_mode.load(Ordering::Acquire)
    }

    /// Updates the active epoch sealed into `NOZDNSS2` snapshot headers.
    pub fn set_active_epoch(&self, epoch: u64) {
        self.active_epoch.store(epoch, Ordering::Release);
    }

    /// Returns the currently active key identifier in the key ring.
    #[must_use]
    pub fn active_key_id(&self) -> u64 {
        self.kem.lock().key_id
    }

    /// Returns all key IDs currently retained in the persistent key ring.
    #[must_use]
    pub fn retained_key_ids(&self) -> Vec<u64> {
        self.ring.lock().iter().map(|k| k.key_id).collect()
    }

    /// Installs an optional cutpoint hook for deterministic `D2.3` 5-cutpoint testing.
    pub fn set_cutpoint_hook<F>(&self, hook: Option<F>)
    where
        F: Fn(PersistCutpoint) -> Result<(), AgentError> + Send + Sync + 'static,
    {
        *self.cutpoint_hook.lock() = hook.map(|f| Box::new(f) as _);
    }

    pub(crate) fn trigger_cutpoint(&self, cp: PersistCutpoint) -> Result<(), AgentError> {
        let guard = self.cutpoint_hook.lock();
        if let Some(hook) = guard.as_ref() {
            hook(cp)?;
        }
        Ok(())
    }

    /// Serializes (`postcard`) and seals `snapshot` in `NOZDNSS1` (under `D3` compat mode) or
    /// `NOZDNSS2` (post-`migration_committed`), enforcing `<= MAX_AGENT_ENC_FILE_BYTES`.
    ///
    /// # Errors
    ///
    /// Returns [`AgentError`] if serialization, size check, `ML-KEM-1024`, or `AES-256-GCM` fails.
    pub fn seal(&self, snapshot: &DnsClusterSnapshot) -> Result<Vec<u8>, AgentError> {
        if self.compat_mode.load(Ordering::Acquire) {
            return self.seal_v1(snapshot);
        }
        let v2 = DnsClusterSnapshotV2 {
            snapshot: snapshot.clone(),
            cache_epoch: self.active_epoch.load(Ordering::Acquire),
        };
        self.seal_v2(&v2)
    }

    /// Serializes and seals `DnsClusterSnapshotV2` in `NOZDNSS2` format.
    ///
    /// # Errors
    ///
    /// Returns [`AgentError`] if serialization, size check, `ML-KEM-1024`, or `AES-256-GCM` fails.
    pub fn seal_v2(&self, snapshot: &DnsClusterSnapshotV2) -> Result<Vec<u8>, AgentError> {
        let mut plaintext = Zeroizing::new(postcard::to_stdvec(snapshot)?);
        let kem_guard = self.kem.lock();
        let (kem_ct, shared_secret) = kem_guard
            .ek
            .encapsulate()
            .map_err(|_| AgentError::Crypto("ML-KEM-1024 encapsulation failed".to_owned()))?;
        let active_key_id = kem_guard.key_id;
        drop(kem_guard);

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

        let dek = derive_dek(shared_secret.as_ref(), &salt_bytes, SNAPSHOT_HKDF_INFO_V2)?;
        let total_len = SNAPSHOT_V2_HEADER_LEN + plaintext.len() + AES_256_GCM.tag_len();
        if total_len > MAX_AGENT_ENC_FILE_BYTES {
            return Err(AgentError::Config(format!(
                "sealed dns_snapshot.enc size {total_len} exceeds MAX_AGENT_ENC_FILE_BYTES ({MAX_AGENT_ENC_FILE_BYTES})"
            )));
        }

        let mut out = Vec::with_capacity(total_len);
        out.extend_from_slice(DNS_SNAPSHOT_MAGIC_V2);
        out.extend_from_slice(&snapshot.snapshot.revision.as_u64().to_le_bytes());
        out.extend_from_slice(&snapshot.cache_epoch.to_le_bytes());
        out.extend_from_slice(&active_key_id.to_le_bytes());
        out.extend_from_slice(kem_ct.as_ref());
        out.extend_from_slice(&salt_bytes);

        let nonce = Nonce::assume_unique_for_key(nonce_bytes);
        dek.seal_in_place_append_tag(
            nonce,
            Aad::from(&out[..SNAPSHOT_V2_AAD_LEN]),
            &mut *plaintext,
        )
        .map_err(|_| AgentError::Crypto("AES-256-GCM seal failed for NOZDNSS2".to_owned()))?;

        out.extend_from_slice(&nonce_bytes);
        out.extend_from_slice(&plaintext);
        Ok(out)
    }

    fn seal_v1(&self, snapshot: &DnsClusterSnapshot) -> Result<Vec<u8>, AgentError> {
        let mut plaintext = Zeroizing::new(postcard::to_stdvec(snapshot)?);
        let total_len = SNAPSHOT_HEADER_LEN + plaintext.len() + AES_256_GCM.tag_len();
        if total_len > MAX_AGENT_ENC_FILE_BYTES {
            return Err(AgentError::Config(format!(
                "sealed dns_snapshot.enc size {total_len} exceeds MAX_AGENT_ENC_FILE_BYTES ({MAX_AGENT_ENC_FILE_BYTES})"
            )));
        }

        let (kem_ct, shared_secret) = self
            .kem
            .lock()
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

        let dek = derive_dek(shared_secret.as_ref(), &salt_bytes, SNAPSHOT_HKDF_INFO_V1)?;

        let mut out = Vec::with_capacity(total_len);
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

    /// Decrypts, authenticates, and deserializes either `NOZDNSS1` or `NOZDNSS2` `dns_snapshot.enc`.
    ///
    /// # Errors
    ///
    /// Returns [`AgentError`] if magic header, length, `ML-KEM-1024` decapsulation, `AES-256-GCM`
    /// tag verification, or `postcard` decoding fails.
    pub fn open(&self, blob: &[u8]) -> Result<DnsClusterSnapshot, AgentError> {
        Ok(self.open_v2(blob)?.snapshot)
    }

    /// Decrypts and returns `(DnsClusterSnapshotV2)` for both `NOZDNSS1` (epoch 0) and `NOZDNSS2`.
    ///
    /// # Errors
    ///
    /// Returns [`AgentError`] if decryption or decoding fails.
    pub fn open_v2(&self, blob: &[u8]) -> Result<DnsClusterSnapshotV2, AgentError> {
        if blob.len() < DNS_SNAPSHOT_MAGIC_V1.len() {
            return Err(AgentError::Crypto(
                "encrypted NOZDNSS1 snapshot payload is truncated".to_owned(),
            ));
        }

        let magic = &blob[..DNS_SNAPSHOT_MAGIC_V1.len()];
        if magic == DNS_SNAPSHOT_MAGIC_V2 {
            let min_len = SNAPSHOT_V2_HEADER_LEN + AES_256_GCM.tag_len();
            if blob.len() < min_len {
                return Err(AgentError::Crypto(
                    "encrypted NOZDNSS2 snapshot payload is truncated".to_owned(),
                ));
            }
            let key_id_start = DNS_SNAPSHOT_MAGIC_V2.len() + 16;
            let key_id = u64::from_le_bytes(
                blob[key_id_start..key_id_start + 8]
                    .try_into()
                    .map_err(|_| AgentError::Crypto("invalid NOZDNSS2 key_id".to_owned()))?,
            );
            let kem_ct_start = DNS_SNAPSHOT_MAGIC_V2.len() + SNAPSHOT_V2_META_LEN;
            let salt_start = kem_ct_start + ML_KEM_1024_CT_LEN;
            let nonce_start = salt_start + HKDF_SALT_LEN;
            let ct_start = nonce_start + NONCE_LEN;

            let kem_ct = &blob[kem_ct_start..salt_start];
            let salt = &blob[salt_start..nonce_start];
            let nonce_bytes: [u8; NONCE_LEN] = blob[nonce_start..ct_start]
                .try_into()
                .map_err(|_| AgentError::Crypto("invalid snapshot nonce length".to_owned()))?;
            let aad = &blob[..nonce_start];

            let shared_secret = self.decapsulate_for_key_id(Some(key_id), kem_ct)?;
            let dek = derive_dek(shared_secret.as_ref(), salt, SNAPSHOT_HKDF_INFO_V2)?;
            let mut in_out = Zeroizing::new(blob[ct_start..].to_vec());
            let plaintext = dek
                .open_in_place(
                    Nonce::assume_unique_for_key(nonce_bytes),
                    Aad::from(aad),
                    &mut in_out,
                )
                .map_err(|_| {
                    AgentError::Crypto(
                        "AES-256-GCM authentication failed for NOZDNSS2 dns_snapshot.enc"
                            .to_owned(),
                    )
                })?;
            return Ok(postcard::from_bytes(plaintext)?);
        }

        if magic == DNS_SNAPSHOT_MAGIC_V1 {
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

            let shared_secret = self.decapsulate_for_key_id(None, kem_ct)?;
            let dek = derive_dek(shared_secret.as_ref(), salt, SNAPSHOT_HKDF_INFO_V1)?;

            let mut in_out = Zeroizing::new(blob[ct_start..].to_vec());
            let plaintext = dek
                .open_in_place(
                    Nonce::assume_unique_for_key(nonce_bytes),
                    Aad::from(aad),
                    &mut in_out,
                )
                .map_err(|_| {
                    AgentError::Crypto(
                        "AES-256-GCM authentication failed for NOZDNSS1 dns_snapshot.enc"
                            .to_owned(),
                    )
                })?;
            let snapshot: DnsClusterSnapshot = postcard::from_bytes(plaintext)?;
            return Ok(DnsClusterSnapshotV2 {
                snapshot,
                cache_epoch: 0,
            });
        }

        Err(AgentError::Crypto(
            "invalid encrypted DNS snapshot magic header (expected NOZDNSS1 or NOZDNSS2)"
                .to_owned(),
        ))
    }

    fn decapsulate_for_key_id(
        &self,
        key_id: Option<u64>,
        kem_ct: &[u8],
    ) -> Result<aws_lc_rs::kem::SharedSecret, AgentError> {
        if let Some(target_id) = key_id {
            let ring = self.ring.lock();
            if let Some(entry) = ring.iter().find(|k| k.key_id == target_id) {
                return entry.dk.decapsulate(Ciphertext::from(kem_ct)).map_err(|_| {
                    AgentError::Crypto(
                        "ML-KEM-1024 decapsulation failed for dns_snapshot.enc".to_owned(),
                    )
                });
            }
        }
        let kem = self.kem.lock();
        if (key_id.is_none() || key_id == Some(kem.key_id))
            && let Ok(ss) = kem.dk.decapsulate(Ciphertext::from(kem_ct))
        {
            return Ok(ss);
        }
        drop(kem);
        let ring = self.ring.lock();
        for entry in ring.iter() {
            if let Ok(ss) = entry.dk.decapsulate(Ciphertext::from(kem_ct)) {
                return Ok(ss);
            }
        }
        Err(AgentError::Crypto(
            "ML-KEM-1024 decapsulation failed for dns_snapshot.enc across key ring".to_owned(),
        ))
    }

    /// Seals and atomically persists `snapshot` to `snapshot_path` (`tmp -> sync_all -> rename ->
    /// parent dir sync_all`, `0o600`), firing Cutpoint 2 before parent dir sync.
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
        write_atomic_snapshot_with_cutpoint(snapshot_path, &sealed, self)
    }

    /// Two-phase key rotation + snapshot commit (`D2.3`):
    /// 1. Generates a new `key_id` and persists `dns_snapshot.keyring` (retaining old keys) with
    ///    file `fsync` + dir `fsync` (Cutpoint 1).
    /// 2. Seals and renames `snapshot_path` (Cutpoint 2 before dir `fsync`).
    /// 3. Updates active `snapshot.key` (`NOZKEMK1`) with file `fsync` + dir `fsync`.
    ///
    /// # Errors
    ///
    /// Returns [`AgentError`] if any key-ring, snapshot, or injected cutpoint fails.
    pub fn rotate_key_and_save_snapshot(
        &self,
        snapshot_path: &Path,
        snapshot: &DnsClusterSnapshot,
    ) -> Result<u64, AgentError> {
        let next_id = {
            let ring = self.ring.lock();
            ring.iter()
                .map(|k| k.key_id)
                .max()
                .unwrap_or(self.kem.lock().key_id)
                .saturating_add(1)
        };
        let next_kem = generate_kem_keypair(next_id)?;
        let next_clone = parse_kem_pair(next_id, &next_kem.raw_bytes)?;

        {
            let mut ring = self.ring.lock();
            ring.push(next_clone);
            if let Some(key_path) = self.key_path.lock().as_ref() {
                let ring_path = keyring_path_for(key_path);
                persist_keyring_file(&ring_path, next_id, &ring)?;
            }
        }
        *self.kem.lock() = next_kem;

        self.trigger_cutpoint(PersistCutpoint::AfterKeyRingBeforeRename)?;

        let sealed = self.seal(snapshot)?;
        write_atomic_snapshot_with_cutpoint(snapshot_path, &sealed, self)?;

        if let Some(key_path) = self.key_path.lock().as_ref() {
            let raw = self.kem.lock().raw_bytes.clone();
            write_atomic(key_path, &raw, true)?;
        }
        Ok(next_id)
    }

    /// Garbage-collects retired keys from `dns_snapshot.keyring` ONLY if they are neither the
    /// active snapshot's key nor referenced in `rollback_referenced_key_ids` (Cutpoint 5).
    ///
    /// # Errors
    ///
    /// Returns [`AgentError`] if writing the compacted key ring fails.
    pub fn gc_old_keys(
        &self,
        snapshot_path: &Path,
        rollback_referenced_key_ids: &[u64],
    ) -> Result<usize, AgentError> {
        let mut keep: HashSet<u64> = rollback_referenced_key_ids.iter().copied().collect();
        let active_id = self.kem.lock().key_id;
        keep.insert(active_id);
        if let Ok(Some(disk_key_id)) = self.inspect_snapshot_key_id(snapshot_path) {
            keep.insert(disk_key_id);
        }

        let mut ring = self.ring.lock();
        let before = ring.len();
        ring.retain(|k| keep.contains(&k.key_id));
        let removed = before.saturating_sub(ring.len());
        self.trigger_cutpoint(PersistCutpoint::DuringKeyGcReplace)?;
        if let Some(key_path) = self.key_path.lock().as_ref() {
            let ring_path = keyring_path_for(key_path);
            persist_keyring_file(&ring_path, active_id, &ring)?;
        }
        Ok(removed)
    }

    /// Reads the `key_id` referenced by an on-disk `NOZDNSS2` snapshot (returns `None` for `NOZDNSS1`).
    ///
    /// # Errors
    ///
    /// Returns [`AgentError`] if reading the file fails.
    pub fn inspect_snapshot_key_id(&self, snapshot_path: &Path) -> Result<Option<u64>, AgentError> {
        if !snapshot_path.is_file() {
            return Ok(None);
        }
        let blob = fs::read(snapshot_path).map_err(|source| AgentError::IoPath {
            path: snapshot_path.to_path_buf(),
            source,
        })?;
        if blob.len() >= DNS_SNAPSHOT_MAGIC_V2.len() + SNAPSHOT_V2_META_LEN
            && &blob[..DNS_SNAPSHOT_MAGIC_V2.len()] == DNS_SNAPSHOT_MAGIC_V2
        {
            let start = DNS_SNAPSHOT_MAGIC_V2.len() + 16;
            let key_id = u64::from_le_bytes(
                blob[start..start + 8]
                    .try_into()
                    .map_err(|_| AgentError::Crypto("invalid NOZDNSS2 key_id".to_owned()))?,
            );
            return Ok(Some(key_id));
        }
        Ok(None)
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

    /// Loads and decrypts `snapshot_path` returning [`DnsClusterSnapshotV2`].
    ///
    /// # Errors
    ///
    /// Returns [`AgentError`] if reading, decrypting, or decoding fails.
    pub fn load_snapshot_v2(
        &self,
        snapshot_path: &Path,
    ) -> Result<Option<DnsClusterSnapshotV2>, AgentError> {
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

fn write_atomic_snapshot_with_cutpoint(
    path: &Path,
    data: &[u8],
    cipher: &DnsSnapshotCipher,
) -> Result<(), AgentError> {
    use std::io::Write as _;
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent).map_err(|source| AgentError::IoPath {
        path: parent.to_path_buf(),
        source,
    })?;

    let mut suffix_bytes = [0u8; 8];
    SystemRandom::new()
        .fill(&mut suffix_bytes)
        .map_err(|_| AgentError::Crypto("CSPRNG failure generating temp suffix".to_owned()))?;
    let suffix = crate::identity::bytes_to_hex(&suffix_bytes);
    let file_name = path.file_name().and_then(|n| n.to_str()).unwrap_or("state");
    let tmp_path = parent.join(format!(".{file_name}.tmp.{suffix}"));

    {
        #[cfg(unix)]
        let mut file = {
            use std::os::unix::fs::OpenOptionsExt as _;
            fs::OpenOptions::new()
                .create_new(true)
                .write(true)
                .mode(0o600)
                .open(&tmp_path)
                .map_err(|source| AgentError::IoPath {
                    path: tmp_path.clone(),
                    source,
                })?
        };
        #[cfg(not(unix))]
        let mut file = fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(&tmp_path)
            .map_err(|source| AgentError::IoPath {
                path: tmp_path.clone(),
                source,
            })?;

        let write_res = (|| -> Result<(), std::io::Error> {
            file.write_all(data)?;
            file.sync_all()?;
            Ok(())
        })();
        if let Err(source) = write_res {
            let _ = fs::remove_file(&tmp_path);
            return Err(AgentError::IoPath {
                path: tmp_path,
                source,
            });
        }
    }

    if let Err(source) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(AgentError::IoPath {
            path: path.to_path_buf(),
            source,
        });
    }
    cipher.trigger_cutpoint(PersistCutpoint::AfterRenameBeforeDirSync)?;
    sync_parent_dir(parent)?;
    Ok(())
}

fn keyring_path_for(key_path: &Path) -> PathBuf {
    let parent = key_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let stem = key_path
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("dns_snapshot");
    parent.join(format!("{stem}.keyring"))
}

fn persist_keyring_file(
    ring_path: &Path,
    active_key_id: u64,
    entries: &[KemKeyPair],
) -> Result<(), AgentError> {
    let persisted = PersistedKeyRing {
        active_key_id,
        entries: entries
            .iter()
            .map(|k| PersistedKeyEntry {
                key_id: k.key_id,
                kem_bytes: k.raw_bytes.to_vec(),
            })
            .collect(),
    };
    let payload = Zeroizing::new(postcard::to_stdvec(&persisted)?);
    let mut out = Zeroizing::new(Vec::with_capacity(KEYRING_MAGIC_V1.len() + payload.len()));
    out.extend_from_slice(KEYRING_MAGIC_V1);
    out.extend_from_slice(&payload);
    write_atomic(ring_path, &out, true)
}

fn load_keyring_file(ring_path: &Path) -> Result<PersistedKeyRing, AgentError> {
    let raw = Zeroizing::new(fs::read(ring_path).map_err(|source| AgentError::IoPath {
        path: ring_path.to_path_buf(),
        source,
    })?);
    let payload = raw.strip_prefix(KEYRING_MAGIC_V1).ok_or_else(|| {
        AgentError::Crypto("invalid NOZKEMR1 dns_snapshot.keyring header".to_owned())
    })?;
    Ok(postcard::from_bytes(payload)?)
}

fn parse_kem_pair(key_id: u64, raw: &[u8]) -> Result<KemKeyPair, AgentError> {
    if raw.len() != KEM_KEY_V1_LEN || &raw[..KEY_MAGIC_V1.len()] != KEY_MAGIC_V1 {
        return Err(AgentError::Crypto(format!(
            "invalid NOZKEMK1 dns_snapshot.key length/header (expected {KEM_KEY_V1_LEN} bytes, got {})",
            raw.len()
        )));
    }
    let ek_start = KEY_MAGIC_V1.len();
    let dk_start = ek_start + ML_KEM_1024_EK_LEN;
    let ek = EncapsulationKey::new(&ML_KEM_1024, &raw[ek_start..dk_start]).map_err(|_| {
        AgentError::Crypto("invalid ML-KEM-1024 encapsulation key in dns_snapshot.key".to_owned())
    })?;
    let dk = DecapsulationKey::new(&ML_KEM_1024, &raw[dk_start..]).map_err(|_| {
        AgentError::Crypto("invalid ML-KEM-1024 decapsulation key in dns_snapshot.key".to_owned())
    })?;
    Ok(KemKeyPair {
        key_id,
        ek,
        dk,
        raw_bytes: Zeroizing::new(raw.to_vec()),
    })
}

fn generate_kem_keypair(key_id: u64) -> Result<KemKeyPair, AgentError> {
    let dk = DecapsulationKey::generate(&ML_KEM_1024)
        .map_err(|_| AgentError::Crypto("ML-KEM-1024 key generation failed".to_owned()))?;
    let ek = dk
        .encapsulation_key()
        .map_err(|_| AgentError::Crypto("ML-KEM-1024 public key extraction failed".to_owned()))?;
    let raw_bytes = encode_kem_key_v1(&ek, &dk)?;
    Ok(KemKeyPair {
        key_id,
        ek,
        dk,
        raw_bytes,
    })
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
    let info_binding = [info];
    let okm = prk
        .expand(&info_binding, &AES_256_GCM)
        .map_err(|_| AgentError::Crypto("HKDF-SHA384 expand failed for snapshot DEK".to_owned()))?;
    okm.fill(&mut *dek_bytes)
        .map_err(|_| AgentError::Crypto("HKDF-SHA384 fill failed for snapshot DEK".to_owned()))?;
    let unbound = UnboundKey::new(&AES_256_GCM, &*dek_bytes)
        .map_err(|_| AgentError::Crypto("failed to initialize AES-256-GCM DEK".to_owned()))?;
    Ok(LessSafeKey::new(unbound))
}
