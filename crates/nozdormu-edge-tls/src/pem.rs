//! Helpers to construct `rustls::sign::CertifiedKey` values exclusively via `aws-lc-rs`.

use std::sync::Arc;

use nozdormu_proto::SecretText;
use rustls::sign::CertifiedKey;
use secrecy::SecretString;

use crate::error::TlsError;

/// Parses a PEM certificate chain and [`SecretText`] PEM private key into a verified
/// [`CertifiedKey`] backed by `aws-lc-rs`.
///
/// # Errors
///
/// Returns [`TlsError::Crypto`] if the PEM chain or private key is invalid or mismatched.
pub fn certified_key_from_pem(
    chain_pem: &str,
    key_pem: &SecretText,
) -> Result<Arc<CertifiedKey>, TlsError> {
    let secret = SecretString::from(key_pem.expose_secret().to_owned());
    let key = lers::crypto::certified_key_from_pem(chain_pem, &secret)?;
    Ok(Arc::new(key))
}

/// Convenience wrapper over [`certified_key_from_pem`] taking a plain `&str` key PEM.
///
/// # Errors
///
/// Returns [`TlsError::Crypto`] if the PEM chain or private key is invalid or mismatched.
pub fn certified_key_from_pem_strs(
    chain_pem: &str,
    key_pem: &str,
) -> Result<Arc<CertifiedKey>, TlsError> {
    let secret = SecretText::new(key_pem);
    certified_key_from_pem(chain_pem, &secret)
}
