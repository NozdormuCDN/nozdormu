//! Shared post-quantum TLS [`CryptoProvider`] configurations for `nozdormu-ctrl` and
//! `nozdormu-edge` backed exclusively by `rustls::crypto::aws_lc_rs`.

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
