//! Errors produced by `nozdormu-edge-tls`.

use thiserror::Error;

/// Error returned when loading certificates, building TLS configs, or managing ACME challenges.
#[derive(Debug, Error)]
pub enum TlsError {
    #[doc = "Certificate validation failed."]
    #[error(transparent)]
    Certificate(#[from] zilliax::Error),
    #[doc = "The active listener could not prove its identity."]
    #[error("serving probe: {0}")]
    Probe(String),
    /// Failed to parse or validate a PEM certificate chain or private key.
    #[error("certificate or private key error: {0}")]
    Crypto(#[from] lers::crypto::CryptoError),

    /// Failed to build a `rustls` server configuration.
    #[error("rustls configuration error: {0}")]
    Rustls(#[from] rustls::Error),

    /// Failed to build a downstream client mTLS certificate verifier.
    #[error("client mTLS verifier error: {0}")]
    ClientVerifier(String),

    /// An ACME protocol identifier, token, or key authorization was malformed.
    #[error("invalid ACME challenge parameter: {0}")]
    AcmeProto(#[from] lers::proto::ProtoError),

    /// Key authorization did not match `<token>.<thumbprint>` for the supplied challenge token.
    #[error("key authorization token mismatch for challenge `{challenge_id}`")]
    ChallengeTokenMismatch {
        /// Identifier of the rejected challenge.
        challenge_id: String,
    },

    /// Failed to present or release an ACME challenge lease.
    #[error("ACME solver error: {0}")]
    Solver(#[from] lers::solver::SolverError),

    /// TLS accept or I/O error.
    #[error("TLS handshake I/O error: {0}")]
    Io(#[from] std::io::Error),
}
