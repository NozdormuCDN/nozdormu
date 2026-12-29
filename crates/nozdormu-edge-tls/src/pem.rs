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
    Ok(nozdormu_gateway_ir::server_key(chain_pem, key_pem, &[])?.0)
}

#[cfg(test)]
pub(crate) fn test_cert(san: &str, algorithm: zilliax::Algorithm) -> Arc<CertifiedKey> {
    let (server, _) = nozdormu_test_pki::server_with([san], algorithm);
    certified_key_from_pem_strs(server.chain.pem(), server.key_pem()).expect("test server identity")
}
