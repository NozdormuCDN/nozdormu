//! Errors produced by `nozdormu-gateway-file`.

use std::path::PathBuf;

use thiserror::Error;

/// Error returned when loading, parsing, or validating a TOML/YAML gateway configuration file.
#[derive(Debug, Error)]
pub enum FileProviderError {
    /// I/O error reading a configuration file or directory.
    #[error("I/O error at {path}: {source}")]
    Io {
        /// File or directory path.
        path: PathBuf,
        /// Underlying I/O error.
        source: std::io::Error,
    },

    /// Failed to parse TOML content.
    #[error("invalid TOML at {path}: {source}")]
    Toml {
        /// Configuration file path.
        path: PathBuf,
        /// Underlying TOML parser error.
        source: toml::de::Error,
    },

    /// Failed to parse YAML content.
    #[error("invalid YAML at {path}: {message}")]
    Yaml {
        /// Configuration file path.
        path: PathBuf,
        /// Parser error message.
        message: String,
    },

    /// Unsupported file extension.
    #[error("unsupported gateway config extension at {path} (expected .toml, .yaml, or .yml)")]
    UnsupportedExtension {
        /// Configuration file path.
        path: PathBuf,
    },

    /// Semantic validation failure preventing snapshot publication.
    #[error("invalid gateway configuration: {0}")]
    Validation(String),
}
