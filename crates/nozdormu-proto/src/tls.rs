//! Shared post-quantum TLS [`CryptoProvider`] configurations for `nozdormu-ctrl` and
//! `nozdormu-edge` backed exclusively by `rustls::crypto::aws_lc_rs`.

use rustls::{SignatureScheme, sign::CertifiedKey};
use std::sync::Arc;

use rustls::crypto::aws_lc_rs::{self, cipher_suite, kx_group};
use rustls::crypto::{CryptoProvider, SupportedKxGroup};

/// Post-quantum and hybrid ML-KEM key-exchange groups ordered by preference.
pub const PQC_KX_GROUPS: [&dyn SupportedKxGroup; 4] = [
    kx_group::X25519MLKEM768,
    kx_group::SECP256R1MLKEM768,
    kx_group::MLKEM1024,
    kx_group::MLKEM768,
];

/// Classical ECDHE key-exchange groups used only as a fallback when `pqc_strict` is `false`.
pub const CLASSICAL_KX_GROUPS: [&dyn SupportedKxGroup; 3] =
    [kx_group::X25519, kx_group::SECP384R1, kx_group::SECP256R1];

/// Priority-ordered key-exchange groups preferring ML-KEM/hybrid PQC with classical ECDHE
/// fallback for legacy public clients and origins.
pub const PRIORITY_KX_GROUPS: [&dyn SupportedKxGroup; 7] = [
    kx_group::X25519MLKEM768,
    kx_group::SECP256R1MLKEM768,
    kx_group::MLKEM1024,
    kx_group::MLKEM768,
    kx_group::X25519,
    kx_group::SECP384R1,
    kx_group::SECP256R1,
];

/// Builds a [`CryptoProvider`] that prioritizes [`PQC_KX_GROUPS`] and falls back to
/// [`CLASSICAL_KX_GROUPS`] for non-strict public and outbound endpoints.
#[must_use]
pub fn pqc_priority_provider() -> Arc<CryptoProvider> {
    let mut provider = aws_lc_rs::default_provider();
    provider.kx_groups = PRIORITY_KX_GROUPS.to_vec();
    Arc::new(provider)
}

/// Builds a strict post-quantum [`CryptoProvider`] allowing only [`PQC_KX_GROUPS`].
#[must_use]
pub fn pqc_strict_provider() -> Arc<CryptoProvider> {
    let mut provider = aws_lc_rs::default_provider();
    provider.kx_groups = PQC_KX_GROUPS.to_vec();
    Arc::new(provider)
}

/// Selects [`pqc_strict_provider`] when `pqc_strict` is `true`, otherwise
/// [`pqc_priority_provider`].
#[must_use]
pub fn provider_for_pqc_strict(pqc_strict: bool) -> Arc<CryptoProvider> {
    if pqc_strict {
        pqc_strict_provider()
    } else {
        pqc_priority_provider()
    }
}

/// Builds the dedicated internal cluster mTLS [`CryptoProvider`]:
/// - `kx_groups` restricted exclusively to [`PQC_KX_GROUPS`] (no classical ECDHE fallback),
/// - `cipher_suites` restricted to `[TLS13_AES_256_GCM_SHA384]` (CNSA 2.0 symmetric strength).
///
/// Callers must pair this provider with `.with_protocol_versions(&[&rustls::version::TLS13])`.
#[must_use]
pub fn cluster_mtls_provider() -> Arc<CryptoProvider> {
    let mut provider = aws_lc_rs::default_provider();
    provider.kx_groups = PQC_KX_GROUPS.to_vec();
    provider.cipher_suites = vec![cipher_suite::TLS13_AES_256_GCM_SHA384];
    Arc::new(provider)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SigFamily {
    MlDsa87,
    MlDsa65,
    MlDsa44,
    Classical,
}

impl SigFamily {
    fn classify(cert: &CertifiedKey) -> Self {
        if cert
            .key
            .choose_scheme(&[SignatureScheme::ML_DSA_87])
            .is_some()
        {
            Self::MlDsa87
        } else if cert
            .key
            .choose_scheme(&[SignatureScheme::ML_DSA_65])
            .is_some()
        {
            Self::MlDsa65
        } else if cert
            .key
            .choose_scheme(&[SignatureScheme::ML_DSA_44])
            .is_some()
        {
            Self::MlDsa44
        } else {
            Self::Classical
        }
    }
}

#[derive(Debug, Default, Clone)]
#[doc = "One server identity per supported signature family, shared by DNS and Edge."]
pub struct CertSlot {
    ml_dsa_87: Option<Arc<CertifiedKey>>,
    ml_dsa_65: Option<Arc<CertifiedKey>>,
    ml_dsa_44: Option<Arc<CertifiedKey>>,
    classical: Option<Arc<CertifiedKey>>,
}

impl CertSlot {
    #[doc = "Whether no signature family has a key."]
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.ml_dsa_87.is_none()
            && self.ml_dsa_65.is_none()
            && self.ml_dsa_44.is_none()
            && self.classical.is_none()
    }

    #[doc = "Replace the matching signature family and return its previous key."]
    pub fn insert(&mut self, cert: Arc<CertifiedKey>) -> Option<Arc<CertifiedKey>> {
        match SigFamily::classify(&cert) {
            SigFamily::MlDsa87 => self.ml_dsa_87.replace(cert),
            SigFamily::MlDsa65 => self.ml_dsa_65.replace(cert),
            SigFamily::MlDsa44 => self.ml_dsa_44.replace(cert),
            SigFamily::Classical => self.classical.replace(cert),
        }
    }

    #[doc = "Replace only families present in another slot."]
    pub fn merge_from(&mut self, other: &Self) {
        if let Some(c) = &other.ml_dsa_87 {
            self.ml_dsa_87 = Some(Arc::clone(c));
        }
        if let Some(c) = &other.ml_dsa_65 {
            self.ml_dsa_65 = Some(Arc::clone(c));
        }
        if let Some(c) = &other.ml_dsa_44 {
            self.ml_dsa_44 = Some(Arc::clone(c));
        }
        if let Some(c) = &other.classical {
            self.classical = Some(Arc::clone(c));
        }
    }

    #[doc = "Select an offered signature scheme with post-quantum preference."]
    #[must_use]
    pub fn select(&self, offered: &[SignatureScheme]) -> Option<Arc<CertifiedKey>> {
        if offered.is_empty() {
            return self
                .classical
                .as_ref()
                .or(self.ml_dsa_87.as_ref())
                .or(self.ml_dsa_65.as_ref())
                .or(self.ml_dsa_44.as_ref())
                .map(Arc::clone);
        }

        for candidate in [
            self.ml_dsa_87.as_ref(),
            self.ml_dsa_65.as_ref(),
            self.ml_dsa_44.as_ref(),
            self.classical.as_ref(),
        ]
        .into_iter()
        .flatten()
        {
            if candidate.key.choose_scheme(offered).is_some() {
                return Some(Arc::clone(candidate));
            }
        }
        None
    }
}
