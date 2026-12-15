//! Error types for [`nozdormu-edge-cache`](crate).

use std::path::PathBuf;

use thiserror::Error;

/// Errors returned by the multi-tier edge cache engine.
#[derive(Debug, Error)]
pub enum CacheError {
    /// Invalid configuration parameter.
    #[error("invalid cache configuration: {0}")]
    Config(String),

    /// Filesystem I/O failure on a region or checkpoint file.
    #[error("cache I/O failure at `{path}`: {source}")]
    IoPath {
        /// File or directory path involved in the operation.
        path: PathBuf,
        /// Underlying OS I/O error.
        #[source]
        source: std::io::Error,
    },

    /// Generic I/O failure.
    #[error("cache I/O failure: {0}")]
    Io(#[from] std::io::Error),

    /// Block or checkpoint checksum / framing corruption detected.
    #[error("corrupt cache record: {0}")]
    Corrupt(String),

    /// Postcard binary serialization or deserialization failure.
    #[error("cache serialization error: {0}")]
    Serialization(#[from] postcard::Error),

    /// Requested byte range is unsatisfiable or malformed.
    #[error("unsatisfiable byte range (total={total_len:?})")]
    InvalidRange {
        /// Known entity total length, if available.
        total_len: Option<u64>,
    },

    /// In-flight singleflight writer cancelled or panicked before committing.
    #[error("cache write permit dropped without committing")]
    DanglingLock,
}
