//! Helpers to construct `rustls::sign::CertifiedKey` values exclusively via `aws-lc-rs`.

use std::sync::Arc;

use nozdormu_proto::SecretText;
use rustls::sign::CertifiedKey;

use crate::error::TlsError;

/// Parses a PEM certificate chain and [`SecretText`] PEM private key into a verified
/// [`CertifiedKey`] backed by `aws-lc-rs`.
///
/// # Errors
///
/// Returns [`TlsError`] if the PEM chain or private key is invalid or mismatched.
pub fn certified_key_from_pem(
    chain_pem: &str,
    key_pem: &SecretText,
) -> Result<Arc<CertifiedKey>, TlsError> {
    certified_key_from_pem_strs(chain_pem, key_pem.expose_secret())
}

/// Convenience wrapper over [`certified_key_from_pem`] taking a plain `&str` key PEM.
///
/// # Errors
///
/// Returns [`TlsError`] if the PEM chain or private key is invalid or mismatched.
pub fn certified_key_from_pem_strs(
    chain_pem: &str,
    key_pem: &str,
) -> Result<Arc<CertifiedKey>, TlsError> {
    let chain = zilliax::Chain::from_pem(chain_pem)?;
    Ok(Arc::new(chain.certified_key(
        key_pem,
        &nozdormu_proto::tls::pqc_priority_provider(),
    )?))
}
