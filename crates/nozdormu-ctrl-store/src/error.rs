//! Error types returned by `nozdormu-ctrl-store`.

use thiserror::Error;

/// Errors raised by [`EnvelopeCipher`](crate::EnvelopeCipher) and [`CtrlStore`](crate::CtrlStore) backends.
#[derive(Debug, Error)]
pub enum StoreError {
    #[doc = "The durable owner, operation or expected version changed."]
    #[error("conflicting certificate or enrollment revision")]
    Conflict,
    /// Failed to initialize or apply an AEAD cipher operation.
    #[error("AEAD cryptographic operation failed: {0}")]
    Crypto(String),

    /// Attempted to decrypt a [`SealedBlob`](nozdormu_proto::SealedBlob) with an unknown `key_id`.
    #[error("unknown encryption key id `{0}`")]
    UnknownKeyId(u32),

    /// Decrypted secret bytes were not valid UTF-8.
    #[error("decrypted secret is not valid UTF-8")]
    InvalidUtf8(#[from] std::string::FromUtf8Error),

    /// JSON serialization or deserialization failed.
    #[error("serialization error: {0}")]
    Serialization(#[from] serde_json::Error),

    /// `redb` database, table, or transaction operation failed.
    #[error("redb storage error: {0}")]
    Redb(String),

    /// Background blocking task failed to join.
    #[error("storage background task panicked or was cancelled: {0}")]
    TaskJoin(#[from] tokio::task::JoinError),

    /// PostgreSQL driver or TLS connection failed.
    #[cfg(feature = "postgres")]
    #[error("postgres error: {0}")]
    Postgres(#[from] tokio_postgres::Error),

    /// PostgreSQL configuration or TLS setup failed.
    #[error("postgres configuration error: {0}")]
    PostgresConfig(String),

    /// Join token does not exist.
    #[error("join token is invalid")]
    InvalidJoinToken,

    /// Join token was already consumed by an earlier enrollment.
    #[error("join token has already been used")]
    JoinTokenAlreadyUsed,

    /// Join token has passed its expiration timestamp.
    #[error("join token has expired")]
    JoinTokenExpired,

    /// Join token was bound to a different `NodeId`.
    #[error("join token is bound to node `{expected}`, not `{actual}`")]
    JoinTokenNodeMismatch {
        /// Expected node ID recorded on the join token.
        expected: String,
        /// Node ID presented during enrollment.
        actual: String,
    },

    /// Requested entity was not found.
    #[error("{kind} `{id}` not found")]
    NotFound {
        /// Kind of entity.
        kind: &'static str,
        /// Entity identifier.
        id: String,
    },

    /// Conflicting or invalid input passed to a store operation.
    #[error("invalid store input: {0}")]
    InvalidInput(String),

    /// Revision counter overflowed `u64::MAX`.
    #[error("revision counter overflow")]
    RevisionOverflow,

    /// Transaction rejected because encoded snapshot, delta batch, or encrypted file exceeds 64 MiB hard gate.
    #[error("capacity limit exceeded: {0}")]
    CapacityLimit(String),

    /// Operation blocked by `D3` migration compatibility gate or `cache_epoch` confirmation precondition.
    #[error("migration or epoch gate blocked: {0}")]
    MigrationBlocked(String),
}

impl From<redb::Error> for StoreError {
    fn from(err: redb::Error) -> Self {
        Self::Redb(err.to_string())
    }
}

impl From<redb::DatabaseError> for StoreError {
    fn from(err: redb::DatabaseError) -> Self {
        Self::Redb(err.to_string())
    }
}

impl From<redb::TransactionError> for StoreError {
    fn from(err: redb::TransactionError) -> Self {
        Self::Redb(err.to_string())
    }
}

impl From<redb::TableError> for StoreError {
    fn from(err: redb::TableError) -> Self {
        Self::Redb(err.to_string())
    }
}

impl From<redb::StorageError> for StoreError {
    fn from(err: redb::StorageError) -> Self {
        Self::Redb(err.to_string())
    }
}

impl From<redb::CommitError> for StoreError {
    fn from(err: redb::CommitError) -> Self {
        Self::Redb(err.to_string())
    }
}

impl From<redb::CompactionError> for StoreError {
    fn from(err: redb::CompactionError) -> Self {
        Self::Redb(err.to_string())
    }
}
