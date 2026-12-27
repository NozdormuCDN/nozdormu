//! Control-plane AEAD envelope encryption (`AES-256-GCM` and
//! `ML-KEM-1024 + HKDF-SHA384 + AES-256-GCM`) and SHA-256 hashing helpers
//! backed exclusively by `aws-lc-rs`.

use std::collections::HashMap;
use std::fmt;

use aws_lc_rs::aead::{AES_256_GCM, Aad, LessSafeKey, Nonce, UnboundKey};
use aws_lc_rs::digest::{SHA256, digest};
use aws_lc_rs::hkdf::{HKDF_SHA384, Salt};
use aws_lc_rs::kem::{AlgorithmId, Ciphertext, DecapsulationKey, EncapsulationKey, ML_KEM_1024};
use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use nozdormu_proto::{SealedBlob, SecretText};
use zeroize::Zeroizing;

use crate::error::StoreError;

/// Legacy symmetric envelope algorithm identifier (`AES-256-GCM`).
pub const ALG_AES_256_GCM: &str = "aes-256-gcm";

/// Post-quantum envelope algorithm identifier (`ML-KEM-1024 + HKDF-SHA384 + AES-256-GCM`).
pub const ALG_ML_KEM_1024_HKDF_SHA384_AES_256_GCM: &str = "ml-kem-1024+hkdf-sha384+aes-256-gcm";

const KEM_KEY_MAGIC: &[u8; 8] = b"NOZKEMK1";
const ML_KEM_1024_EK_LEN: usize = 1568;
const ML_KEM_1024_DK_LEN: usize = 3168;
const ML_KEM_1024_CT_LEN: usize = 1568;
const KEM_HKDF_INFO: &[u8] = b"nozdormu-ctrl-envelope-v2";
const KEM_HKDF_SALT_LEN: usize = 16;

/// Domain-separated Additional Authenticated Data (AAD) binding a [`SealedBlob`] to its owning
/// tenant, entity kind, and entity identifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SecretAad<'a> {
    /// Owning tenant ID (or `"__cluster__"` / `"__acme__"` for control-plane internal secrets).
    pub tenant_id: &'a str,
    /// Logical entity kind (e.g. `"site_url_auth"`, `"upstream_origin_mtls"`, `"certificate_key"`).
    pub entity_kind: &'a str,
    /// Stable entity identifier within the kind.
    pub entity_id: &'a str,
}

impl<'a> SecretAad<'a> {
    /// Constructs a [`SecretAad`] binding `(tenant_id, entity_kind, entity_id)`.
    #[must_use]
    pub const fn new(tenant_id: &'a str, entity_kind: &'a str, entity_id: &'a str) -> Self {
        Self {
            tenant_id,
            entity_kind,
            entity_id,
        }
    }

    /// Canonical AAD for a site's URL authentication HMAC secret.
    #[must_use]
    pub const fn site_url_auth(tenant_id: &'a str, site_id: &'a str) -> Self {
        Self::new(tenant_id, "site_url_auth", site_id)
    }

    /// Canonical AAD for an upstream pool's origin client mTLS private key.
    #[must_use]
    pub const fn upstream_origin_mtls(tenant_id: &'a str, pool_id: &'a str) -> Self {
        Self::new(tenant_id, "upstream_origin_mtls", pool_id)
    }

    /// Canonical AAD for a TLS certificate private key.
    #[must_use]
    pub const fn certificate_key(tenant_id: &'a str, cert_id: &'a str) -> Self {
        Self::new(tenant_id, "certificate_key", cert_id)
    }

    /// Canonical AAD for the internal cluster root CA private key.
    #[must_use]
    pub const fn cluster_ca() -> Self {
        Self::new("__cluster__", "cluster_ca", "root")
    }

    /// Canonical AAD for an ACME account key.
    #[must_use]
    pub const fn acme_account(account_id: &'a str) -> Self {
        Self::new("__acme__", "acme_account", account_id)
    }

    /// Canonical AAD for an ACME pending rollover account key.
    #[must_use]
    pub const fn acme_account_pending(account_id: &'a str) -> Self {
        Self::new("__acme__", "acme_account_pending", account_id)
    }

    /// Canonical AAD for an ACME-managed certificate private key.
    #[must_use]
    pub const fn acme_cert(cert_name: &'a str) -> Self {
        Self::new("__acme__", "acme_cert", cert_name)
    }

    /// Canonical AAD for a `DNSSEC` signing private key (`key_id` formatted as
    /// `"{zone_id}:{ksk|zsk}:{key_tag}"`).
    #[must_use]
    pub const fn dnssec_key(tenant_id: &'a str, key_id: &'a str) -> Self {
        Self::new(tenant_id, "dnssec_key", key_id)
    }

    /// Length-prefixed canonical encoding preventing cross-field delimiter collisions.
    fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(
            22 + 12 + self.tenant_id.len() + self.entity_kind.len() + self.entity_id.len(),
        );
        out.extend_from_slice(b"nozdormu-ctrl-aead-v1\0");
        for part in [self.tenant_id, self.entity_kind, self.entity_id] {
            let len = u32::try_from(part.len()).unwrap_or(u32::MAX);
            out.extend_from_slice(&len.to_be_bytes());
            out.extend_from_slice(part.as_bytes());
        }
        out
    }
}

struct KemKeyPair {
    ek: EncapsulationKey<AlgorithmId>,
    dk: DecapsulationKey<AlgorithmId>,
}

impl KemKeyPair {
    fn generate() -> Result<(Self, Zeroizing<Vec<u8>>), StoreError> {
        let dk = DecapsulationKey::generate(&ML_KEM_1024)
            .map_err(|_| StoreError::Crypto("ML-KEM-1024 key generation failed".to_owned()))?;
        let ek = dk.encapsulation_key().map_err(|_| {
            StoreError::Crypto("ML-KEM-1024 encapsulation key extraction failed".to_owned())
        })?;
        let ek_bytes = ek
            .key_bytes()
            .map_err(|_| StoreError::Crypto("ML-KEM-1024 ek serialization failed".to_owned()))?;
        let dk_bytes = dk
            .key_bytes()
            .map_err(|_| StoreError::Crypto("ML-KEM-1024 dk serialization failed".to_owned()))?;

        let ek_len = ML_KEM_1024_EK_LEN;
        let dk_len = ML_KEM_1024_DK_LEN;
        if ek_bytes.as_ref().len() != ek_len || dk_bytes.as_ref().len() != dk_len {
            return Err(StoreError::Crypto(
                "ML-KEM-1024 generated unexpected key byte lengths".to_owned(),
            ));
        }

        let mut encoded = Zeroizing::new(Vec::with_capacity(KEM_KEY_MAGIC.len() + ek_len + dk_len));
        encoded.extend_from_slice(KEM_KEY_MAGIC);
        encoded.extend_from_slice(ek_bytes.as_ref());
        encoded.extend_from_slice(dk_bytes.as_ref());

        Ok((Self { ek, dk }, encoded))
    }

    fn from_nozkemk1_bytes(key_bytes: &[u8]) -> Result<Self, StoreError> {
        let ek_len = ML_KEM_1024_EK_LEN;
        let dk_len = ML_KEM_1024_DK_LEN;
        let expected_len = KEM_KEY_MAGIC.len() + ek_len + dk_len;

        if key_bytes.len() != expected_len {
            return Err(StoreError::Crypto(format!(
                "invalid ML-KEM-1024 key length: expected {expected_len}, got {}",
                key_bytes.len()
            )));
        }
        if !key_bytes.starts_with(KEM_KEY_MAGIC) {
            return Err(StoreError::Crypto(
                "invalid ML-KEM-1024 key magic header (expected NOZKEMK1)".to_owned(),
            ));
        }

        let ek_start = KEM_KEY_MAGIC.len();
        let dk_start = ek_start + ek_len;
        let ek = EncapsulationKey::new(&ML_KEM_1024, &key_bytes[ek_start..dk_start])
            .map_err(|_| StoreError::Crypto("invalid ML-KEM-1024 encapsulation key".to_owned()))?;
        let dk = DecapsulationKey::new(&ML_KEM_1024, &key_bytes[dk_start..expected_len])
            .map_err(|_| StoreError::Crypto("invalid ML-KEM-1024 decapsulation key".to_owned()))?;
        Ok(Self { ek, dk })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PrimaryMode {
    Symmetric,
    Kem,
}

/// Control-plane AEAD cipher supporting classical `AES-256-GCM` and post-quantum
/// `ML-KEM-1024 + HKDF-SHA384 + AES-256-GCM` envelope encryption via `aws-lc-rs` with 12-byte
/// CSPRNG nonces and isolated KEM/symmetric historical key namespaces for non-disruptive KEK
/// rotation and upgrade.
pub struct EnvelopeCipher {
    primary_key_id: u32,
    primary_mode: PrimaryMode,
    primary_symmetric: Option<LessSafeKey>,
    primary_kem: Option<KemKeyPair>,
    previous_symmetric_keys: HashMap<u32, LessSafeKey>,
    previous_kem_keys: HashMap<u32, KemKeyPair>,
    rng: SystemRandom,
}

impl fmt::Debug for EnvelopeCipher {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mode = match self.primary_mode {
            PrimaryMode::Symmetric => ALG_AES_256_GCM,
            PrimaryMode::Kem => ALG_ML_KEM_1024_HKDF_SHA384_AES_256_GCM,
        };
        f.debug_struct("EnvelopeCipher")
            .field("primary_key_id", &self.primary_key_id)
            .field("mode", &mode)
            .field(
                "previous_symmetric_key_count",
                &self.previous_symmetric_keys.len(),
            )
            .field("previous_kem_key_count", &self.previous_kem_keys.len())
            .finish_non_exhaustive()
    }
}

fn derive_kem_dek(shared_secret: &[u8], hkdf_salt: &[u8]) -> Result<LessSafeKey, StoreError> {
    let mut dek_bytes = Zeroizing::new([0u8; 32]);
    let prk = Salt::new(HKDF_SHA384, hkdf_salt).extract(shared_secret);
    let okm = prk
        .expand(&[KEM_HKDF_INFO], &AES_256_GCM)
        .map_err(|_| StoreError::Crypto("HKDF-SHA384 expand failed".to_owned()))?;
    okm.fill(&mut *dek_bytes)
        .map_err(|_| StoreError::Crypto("HKDF-SHA384 key fill failed".to_owned()))?;
    let unbound = UnboundKey::new(&AES_256_GCM, &*dek_bytes)
        .map_err(|_| StoreError::Crypto("invalid derived AES-256-GCM DEK".to_owned()))?;
    Ok(LessSafeKey::new(unbound))
}

fn build_kem_aad(base_aad: &[u8], kem_ct: &[u8], hkdf_salt: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(base_aad.len() + 1 + kem_ct.len() + hkdf_salt.len());
    out.extend_from_slice(base_aad);
    out.push(b'|');
    out.extend_from_slice(kem_ct);
    out.extend_from_slice(hkdf_salt);
    out
}

impl EnvelopeCipher {
    /// Creates an [`EnvelopeCipher`] with the given primary key ID and 256-bit key material.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Crypto`] if `aws-lc-rs` rejects the key length.
    pub fn new(primary_key_id: u32, mut key_bytes: [u8; 32]) -> Result<Self, StoreError> {
        use zeroize::Zeroize as _;
        let unbound = UnboundKey::new(&AES_256_GCM, &key_bytes)
            .map_err(|_| StoreError::Crypto("invalid AES-256-GCM key material".to_owned()))?;
        key_bytes.zeroize();
        Ok(Self {
            primary_key_id,
            primary_mode: PrimaryMode::Symmetric,
            primary_symmetric: Some(LessSafeKey::new(unbound)),
            primary_kem: None,
            previous_symmetric_keys: HashMap::new(),
            previous_kem_keys: HashMap::new(),
            rng: SystemRandom::new(),
        })
    }

    /// Generates an ephemeral random 256-bit [`EnvelopeCipher`] via `aws-lc-rs` `SystemRandom`.
    ///
    /// Useful for tests or ephemeral in-memory control planes.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Crypto`] if CSPRNG generation fails.
    pub fn generate_random(key_id: u32) -> Result<Self, StoreError> {
        let rng = SystemRandom::new();
        let mut key_bytes = Zeroizing::new([0u8; 32]);
        rng.fill(&mut *key_bytes)
            .map_err(|_| StoreError::Crypto("CSPRNG failed to generate KEK".to_owned()))?;
        Self::new(key_id, *key_bytes)
    }

    /// Generates a new `ML-KEM-1024` primary [`EnvelopeCipher`] and returns both the cipher and
    /// serialized `NOZKEMK1` key material (`8B magic + 1568B ek + 3168B dk = 4744B`).
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Crypto`] if `aws-lc-rs` key generation or serialization fails.
    pub fn generate_kem_1024(
        primary_key_id: u32,
    ) -> Result<(Self, Zeroizing<Vec<u8>>), StoreError> {
        let (pair, encoded) = KemKeyPair::generate()?;
        let cipher = Self {
            primary_key_id,
            primary_mode: PrimaryMode::Kem,
            primary_symmetric: None,
            primary_kem: Some(pair),
            previous_symmetric_keys: HashMap::new(),
            previous_kem_keys: HashMap::new(),
            rng: SystemRandom::new(),
        };
        Ok((cipher, encoded))
    }

    /// Constructs a `ML-KEM-1024` primary [`EnvelopeCipher`] from serialized `NOZKEMK1` bytes
    /// (`4744B`: `b"NOZKEMK1" || ek(1568B) || dk(3168B)`).
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Crypto`] if the magic header, byte length, or key bytes are invalid.
    pub fn from_kem_1024_bytes(primary_key_id: u32, key_bytes: &[u8]) -> Result<Self, StoreError> {
        let pair = KemKeyPair::from_nozkemk1_bytes(key_bytes)?;
        Ok(Self {
            primary_key_id,
            primary_mode: PrimaryMode::Kem,
            primary_symmetric: None,
            primary_kem: Some(pair),
            previous_symmetric_keys: HashMap::new(),
            previous_kem_keys: HashMap::new(),
            rng: SystemRandom::new(),
        })
    }

    /// Registers a retired symmetric KEK under `key_id` so older [`SealedBlob`] records remain
    /// readable during key rotation.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::InvalidInput`] if `key_id` collides with a symmetric primary
    /// `primary_key_id`, or [`StoreError::Crypto`] if `aws-lc-rs` rejects the key.
    pub fn with_previous_key(
        mut self,
        key_id: u32,
        mut key_bytes: [u8; 32],
    ) -> Result<Self, StoreError> {
        use zeroize::Zeroize as _;
        if self.primary_mode == PrimaryMode::Symmetric && key_id == self.primary_key_id {
            key_bytes.zeroize();
            return Err(StoreError::InvalidInput(format!(
                "previous key id `{key_id}` matches primary key id"
            )));
        }
        let unbound = UnboundKey::new(&AES_256_GCM, &key_bytes)
            .map_err(|_| StoreError::Crypto("invalid AES-256-GCM key material".to_owned()))?;
        key_bytes.zeroize();
        self.previous_symmetric_keys
            .insert(key_id, LessSafeKey::new(unbound));
        Ok(self)
    }

    /// Registers a legacy 256-bit symmetric KEK in the isolated symmetric key namespace so
    /// pre-PQC [`SealedBlob`] records (even with the same `key_id` as an upgraded `ML-KEM-1024`
    /// primary key) remain readable without key ID collisions.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::InvalidInput`] if the primary key is itself symmetric with the same
    /// `key_id`, or [`StoreError::Crypto`] if `aws-lc-rs` rejects the key.
    pub fn with_legacy_symmetric_key(
        mut self,
        key_id: u32,
        mut key_bytes: [u8; 32],
    ) -> Result<Self, StoreError> {
        use zeroize::Zeroize as _;
        if self.primary_mode == PrimaryMode::Symmetric && key_id == self.primary_key_id {
            key_bytes.zeroize();
            return Err(StoreError::InvalidInput(format!(
                "legacy symmetric key id `{key_id}` matches symmetric primary key id"
            )));
        }
        let unbound = UnboundKey::new(&AES_256_GCM, &key_bytes)
            .map_err(|_| StoreError::Crypto("invalid AES-256-GCM key material".to_owned()))?;
        key_bytes.zeroize();
        self.previous_symmetric_keys
            .insert(key_id, LessSafeKey::new(unbound));
        Ok(self)
    }

    /// Registers a retired `ML-KEM-1024` `NOZKEMK1` KEK under `key_id` in the KEM key namespace
    /// so older post-quantum [`SealedBlob`] records remain readable during KEM key rotation.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::InvalidInput`] if `key_id` collides with a KEM primary
    /// `primary_key_id`, or [`StoreError::Crypto`] if `key_bytes` is malformed.
    pub fn with_previous_kem_1024(
        mut self,
        key_id: u32,
        key_bytes: &[u8],
    ) -> Result<Self, StoreError> {
        if self.primary_mode == PrimaryMode::Kem && key_id == self.primary_key_id {
            return Err(StoreError::InvalidInput(format!(
                "previous KEM key id `{key_id}` matches primary key id"
            )));
        }
        let pair = KemKeyPair::from_nozkemk1_bytes(key_bytes)?;
        self.previous_kem_keys.insert(key_id, pair);
        Ok(self)
    }

    /// Returns the active primary `key_id` stamped onto newly sealed blobs.
    #[must_use]
    pub const fn primary_key_id(&self) -> u32 {
        self.primary_key_id
    }

    /// Seals `plaintext` using the active primary key (`ML-KEM-1024 + HKDF-SHA384 + AES-256-GCM`
    /// when configured with a KEM key, or classical `AES-256-GCM`), a fresh 12-byte CSPRNG nonce,
    /// and canonical `aad`.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Crypto`] if CSPRNG generation, KEM encapsulation, HKDF derivation, or
    /// AEAD sealing fails.
    pub fn seal(&self, aad: SecretAad<'_>, plaintext: &[u8]) -> Result<SealedBlob, StoreError> {
        let mut nonce_bytes = [0u8; 12];
        self.rng
            .fill(&mut nonce_bytes)
            .map_err(|_| StoreError::Crypto("CSPRNG failed to generate AEAD nonce".to_owned()))?;

        let base_aad = aad.encode();
        let mut in_out = Vec::with_capacity(plaintext.len() + AES_256_GCM.tag_len());
        in_out.extend_from_slice(plaintext);

        match self.primary_mode {
            PrimaryMode::Symmetric => {
                let primary_key = self.primary_symmetric.as_ref().ok_or_else(|| {
                    StoreError::Crypto("missing primary symmetric key".to_owned())
                })?;
                primary_key
                    .seal_in_place_append_tag(
                        Nonce::assume_unique_for_key(nonce_bytes),
                        Aad::from(base_aad.as_slice()),
                        &mut in_out,
                    )
                    .map_err(|_| StoreError::Crypto("AES-256-GCM seal failed".to_owned()))?;

                Ok(SealedBlob {
                    key_id: self.primary_key_id,
                    nonce: nonce_bytes,
                    ciphertext: in_out,
                    algorithm: None,
                    kem_ciphertext: None,
                    hkdf_salt: None,
                })
            }
            PrimaryMode::Kem => {
                let primary_kem = self
                    .primary_kem
                    .as_ref()
                    .ok_or_else(|| StoreError::Crypto("missing primary ML-KEM key".to_owned()))?;
                let (kem_ct, shared_secret) = primary_kem.ek.encapsulate().map_err(|_| {
                    StoreError::Crypto("ML-KEM-1024 encapsulation failed".to_owned())
                })?;
                let kem_ct_bytes = kem_ct.as_ref().to_vec();

                let mut salt = [0u8; KEM_HKDF_SALT_LEN];
                self.rng.fill(&mut salt).map_err(|_| {
                    StoreError::Crypto("CSPRNG failed to generate HKDF salt".to_owned())
                })?;

                let dek = derive_kem_dek(shared_secret.as_ref(), &salt)?;
                let full_aad = build_kem_aad(&base_aad, &kem_ct_bytes, &salt);

                dek.seal_in_place_append_tag(
                    Nonce::assume_unique_for_key(nonce_bytes),
                    Aad::from(full_aad.as_slice()),
                    &mut in_out,
                )
                .map_err(|_| StoreError::Crypto("AES-256-GCM KEM seal failed".to_owned()))?;

                Ok(SealedBlob {
                    key_id: self.primary_key_id,
                    nonce: nonce_bytes,
                    ciphertext: in_out,
                    algorithm: Some(ALG_ML_KEM_1024_HKDF_SHA384_AES_256_GCM.to_owned()),
                    kem_ciphertext: Some(kem_ct_bytes),
                    hkdf_salt: Some(salt.to_vec()),
                })
            }
        }
    }

    /// Seals a [`SecretText`] payload under `aad`.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Crypto`] if sealing fails.
    pub fn seal_text(
        &self,
        aad: SecretAad<'_>,
        plaintext: &SecretText,
    ) -> Result<SealedBlob, StoreError> {
        self.seal(aad, plaintext.as_bytes())
    }

    fn lookup_symmetric_key(&self, key_id: u32) -> Result<&LessSafeKey, StoreError> {
        if self.primary_mode == PrimaryMode::Symmetric
            && key_id == self.primary_key_id
            && let Some(ref key) = self.primary_symmetric
        {
            return Ok(key);
        }
        self.previous_symmetric_keys
            .get(&key_id)
            .ok_or(StoreError::UnknownKeyId(key_id))
    }

    fn lookup_kem_key(&self, key_id: u32) -> Result<&KemKeyPair, StoreError> {
        if self.primary_mode == PrimaryMode::Kem
            && key_id == self.primary_key_id
            && let Some(ref pair) = self.primary_kem
        {
            return Ok(pair);
        }
        self.previous_kem_keys
            .get(&key_id)
            .ok_or(StoreError::UnknownKeyId(key_id))
    }

    /// Decrypts and authenticates `blob` against `aad`, returning a zeroizing byte buffer.
    ///
    /// Dispatches between the isolated `ML-KEM-1024` and legacy `AES-256-GCM` key namespaces based
    /// on `blob.algorithm` and `blob.kem_ciphertext`.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::UnknownKeyId`] if `blob.key_id` is unrecognized in the corresponding
    /// key namespace, or [`StoreError::Crypto`] if envelope metadata is malformed/unsupported or
    /// ciphertext tampering / AAD mismatch is detected.
    pub fn open(
        &self,
        aad: SecretAad<'_>,
        blob: &SealedBlob,
    ) -> Result<Zeroizing<Vec<u8>>, StoreError> {
        let is_kem = match blob.algorithm.as_deref() {
            Some(ALG_ML_KEM_1024_HKDF_SHA384_AES_256_GCM) => true,
            Some(ALG_AES_256_GCM) => {
                if blob.kem_ciphertext.is_some() || blob.hkdf_salt.is_some() {
                    return Err(StoreError::Crypto(
                        "unexpected KEM fields on aes-256-gcm sealed blob".to_owned(),
                    ));
                }
                false
            }
            Some(other) => {
                return Err(StoreError::Crypto(format!(
                    "unsupported sealed blob algorithm `{other}`"
                )));
            }
            None => {
                if blob.kem_ciphertext.is_some() {
                    true
                } else if blob.hkdf_salt.is_some() {
                    return Err(StoreError::Crypto(
                        "unexpected hkdf_salt without kem_ciphertext".to_owned(),
                    ));
                } else {
                    false
                }
            }
        };

        let base_aad = aad.encode();
        let mut in_out = Zeroizing::new(blob.ciphertext.clone());

        if is_kem {
            let kem_ct = blob.kem_ciphertext.as_deref().ok_or_else(|| {
                StoreError::Crypto("missing kem_ciphertext on ML-KEM-1024 sealed blob".to_owned())
            })?;
            let expected_ct_len = ML_KEM_1024_CT_LEN;
            if kem_ct.len() != expected_ct_len {
                return Err(StoreError::Crypto(format!(
                    "invalid kem_ciphertext length: expected {expected_ct_len}, got {}",
                    kem_ct.len()
                )));
            }
            let salt = blob.hkdf_salt.as_deref().ok_or_else(|| {
                StoreError::Crypto("missing hkdf_salt on ML-KEM-1024 sealed blob".to_owned())
            })?;
            if salt.len() != KEM_HKDF_SALT_LEN {
                return Err(StoreError::Crypto(format!(
                    "invalid hkdf_salt length: expected {KEM_HKDF_SALT_LEN}, got {}",
                    salt.len()
                )));
            }

            let pair = self.lookup_kem_key(blob.key_id)?;
            let shared_secret = pair
                .dk
                .decapsulate(Ciphertext::from(kem_ct))
                .map_err(|_| StoreError::Crypto("ML-KEM-1024 decapsulation failed".to_owned()))?;
            let dek = derive_kem_dek(shared_secret.as_ref(), salt)?;
            let full_aad = build_kem_aad(&base_aad, kem_ct, salt);

            let plain_len = dek
                .open_in_place(
                    Nonce::assume_unique_for_key(blob.nonce),
                    Aad::from(full_aad.as_slice()),
                    &mut in_out,
                )
                .map_err(|_| {
                    StoreError::Crypto(
                        "ML-KEM-1024 AEAD authentication or AAD verification failed".to_owned(),
                    )
                })?
                .len();
            in_out.truncate(plain_len);
            Ok(in_out)
        } else {
            let key = self.lookup_symmetric_key(blob.key_id)?;
            let plain_len = key
                .open_in_place(
                    Nonce::assume_unique_for_key(blob.nonce),
                    Aad::from(base_aad.as_slice()),
                    &mut in_out,
                )
                .map_err(|_| {
                    StoreError::Crypto(
                        "AES-256-GCM authentication or AAD verification failed".to_owned(),
                    )
                })?
                .len();
            in_out.truncate(plain_len);
            Ok(in_out)
        }
    }

    /// Decrypts `blob` against `aad` and converts it into a [`SecretText`].
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::UnknownKeyId`], [`StoreError::Crypto`], or [`StoreError::InvalidUtf8`].
    pub fn open_text(
        &self,
        aad: SecretAad<'_>,
        blob: &SealedBlob,
    ) -> Result<SecretText, StoreError> {
        let mut raw = self.open(aad, blob)?;
        let owned = std::mem::take(&mut *raw);
        let s = String::from_utf8(owned)?;
        Ok(SecretText::new(s))
    }
}

/// Computes the SHA-256 digest of `input` using `aws-lc-rs`.
#[must_use]
pub fn sha256_bytes(input: &[u8]) -> [u8; 32] {
    let d = digest(&SHA256, input);
    let mut out = [0u8; 32];
    out.copy_from_slice(d.as_ref());
    out
}

/// Computes the lowercase hexadecimal SHA-256 digest of `input` using `aws-lc-rs`.
#[must_use]
pub fn sha256_hex(input: &[u8]) -> String {
    bytes_to_hex(&sha256_bytes(input))
}

/// Encodes arbitrary bytes into lowercase hexadecimal.
#[must_use]
pub fn bytes_to_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(char::from(HEX[usize::from(b >> 4)]));
        out.push(char::from(HEX[usize::from(b & 0x0f)]));
    }
    out
}

/// Generates `N` random bytes from `aws_lc_rs::rand::SystemRandom`.
///
/// # Errors
///
/// Returns [`StoreError::Crypto`] if CSPRNG generation fails.
pub fn random_bytes<const N: usize>() -> Result<[u8; N], StoreError> {
    let rng = SystemRandom::new();
    let mut buf = [0u8; N];
    rng.fill(&mut buf)
        .map_err(|_| StoreError::Crypto("CSPRNG random generation failed".to_owned()))?;
    Ok(buf)
}
