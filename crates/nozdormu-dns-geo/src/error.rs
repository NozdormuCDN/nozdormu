//! Error types for `nozdormu-dns-geo`.

use thiserror::Error;

/// Errors returned by `MMDB` parsing, building, `CIDR` parsing, and geo-engine operations.
#[derive(Debug, Error)]
pub enum GeoError {
    /// I/O failure while reading an `MMDB` file.
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    /// The `MMDB` metadata magic marker (`\xab\xcd\xefMaxMind.com`) was not found within the trailing 128 KiB.
    #[error("MMDB metadata magic marker not found")]
    MissingMetadataMarker,

    /// The `MMDB` file is truncated or contains an out-of-bounds offset.
    #[error("truncated or out-of-bounds MMDB data at offset {offset}")]
    TruncatedData {
        /// Byte offset where truncation or out-of-bounds access occurred.
        offset: usize,
    },

    /// The `MMDB` metadata map is malformed or missing required fields.
    #[error("invalid MMDB metadata: {0}")]
    InvalidMetadata(String),

    /// Unsupported `MMDB` `record_size` (only `24`, `28`, and `32` bits are supported).
    #[error("unsupported MMDB record_size {0} (expected 24, 28, or 32)")]
    UnsupportedRecordSize(u16),

    /// Unsupported `MMDB` `ip_version` (only `4` and `6` are supported).
    #[error("unsupported MMDB ip_version {0} (expected 4 or 6)")]
    UnsupportedIpVersion(u16),

    /// Search tree record value falls in the invalid separator gap (`node_count < record < node_count + 16`) or exceeds data bounds.
    #[error("invalid MMDB tree record {record} (node_count={node_count})")]
    InvalidTreeRecord {
        /// Decoded record value from the search tree node.
        record: usize,
        /// Total node count in the search tree.
        node_count: usize,
    },

    /// Pointer dereference depth exceeded the safety limit (`16` hops) or container nesting exceeded limit.
    #[error("MMDB pointer dereference depth exceeded")]
    PointerDepthExceeded,

    /// Unexpected or unsupported `MMDB` data type tag.
    #[error("unexpected or unsupported MMDB data type {0}")]
    InvalidDataType(u8),

    /// Invalid UTF-8 string inside the `MMDB` data or metadata section.
    #[error("invalid UTF-8 string in MMDB: {0}")]
    InvalidUtf8(#[from] std::str::Utf8Error),

    /// Invalid `CIDR` string passed to [`crate::MmdbBuilder`] or [`crate::OverrideRadixTrie`].
    #[error("invalid CIDR '{cidr}': {reason}")]
    InvalidCidr {
        /// The rejected `CIDR` string.
        cidr: String,
        /// Description of the parse or validation error.
        reason: String,
    },

    /// The `MMDB` database cannot be encoded with the requested `record_size`.
    #[error(
        "MMDB data and tree exceed capacity of {record_size}-bit records (max_record={max_record}, needed={needed})"
    )]
    RecordSizeOverflow {
        /// Configured record bit width (`24`, `28`, or `32`).
        record_size: u16,
        /// Maximum representable record value for `record_size`.
        max_record: usize,
        /// Maximum record value actually required.
        needed: usize,
    },
}
