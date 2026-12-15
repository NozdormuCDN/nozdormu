//! Why an `xtask` step or policy check failed.

use std::error::Error;
use std::fmt;
use std::io;
use std::path::PathBuf;
use std::process::ExitStatus;

/// Error returned by `cargo xtask` commands.
#[derive(Debug)]
pub(crate) enum TaskError {
    /// A command could not be spawned.
    Spawn {
        /// Command line that failed to start.
        command: String,
        /// Underlying I/O error.
        source: io::Error,
    },
    /// A command exited with a non-zero status.
    Failed {
        /// Command line that failed.
        command: String,
        /// Exit status reported by the child process.
        status: ExitStatus,
    },
    /// A file could not be read.
    Io {
        /// File path.
        path: PathBuf,
        /// Underlying I/O error.
        source: io::Error,
    },
    /// A JSON payload (such as `cargo metadata`) could not be parsed.
    Json {
        /// Context describing what was being parsed.
        context: &'static str,
        /// Underlying JSON parse error.
        source: serde_json::Error,
    },
    /// A TOML manifest or config could not be parsed.
    Toml {
        /// Path to the TOML file.
        path: PathBuf,
        /// Underlying TOML parse error.
        source: toml::de::Error,
    },
    /// `rustc -vV` output could not be decoded or missed the `host:` line.
    HostTriple(String),
    /// One or more workspace policy or dependency checks failed.
    PolicyViolation(Vec<String>),
}

impl fmt::Display for TaskError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Spawn { command, .. } => write!(f, "could not run `{command}`"),
            Self::Failed { command, status } => write!(f, "`{command}` failed ({status})"),
            Self::Io { path, .. } => write!(f, "could not read {}", path.display()),
            Self::Json { context, .. } => write!(f, "could not parse JSON for {context}"),
            Self::Toml { path, .. } => write!(f, "could not parse TOML at {}", path.display()),
            Self::HostTriple(detail) => write!(f, "could not determine host triple: {detail}"),
            Self::PolicyViolation(violations) => {
                writeln!(f, "dependency/workspace policy check failed:")?;
                for v in violations {
                    writeln!(f, "  - {v}")?;
                }
                Ok(())
            }
        }
    }
}

impl Error for TaskError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Spawn { source, .. } | Self::Io { source, .. } => Some(source),
            Self::Json { source, .. } => Some(source),
            Self::Toml { source, .. } => Some(source),
            Self::Failed { .. } | Self::HostTriple(_) | Self::PolicyViolation(_) => None,
        }
    }
}
