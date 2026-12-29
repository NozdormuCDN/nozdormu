//! Errors returned by static file server initialization and request path handling.

use std::path::PathBuf;

use thiserror::Error;

/// Error returned when validating or opening a static file server root directory.
#[derive(Debug, Error)]
pub enum StaticError {
    /// The configured root directory could not be resolved or opened.
    #[error("invalid static root `{path}`: {source}")]
    RootIo {
        /// Configured root path.
        path: PathBuf,
        /// Underlying I/O error.
        source: std::io::Error,
    },
    /// The configured root path exists but is not a directory.
    #[error("static root `{0}` is not a directory")]
    RootNotDirectory(PathBuf),
}
