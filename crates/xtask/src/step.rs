//! Subprocess helpers that run in the workspace root and echo commands before executing them.

use std::ffi::OsStr;
use std::fmt;
use std::io::{self, Write as _};
use std::path::Path;
use std::process::{Command, Stdio};

use crate::task_error::TaskError;

/// Returns the workspace root directory (`crates/xtask/../..`).
pub(crate) fn workspace_root() -> &'static Path {
    Path::new(concat!(env!("CARGO_MANIFEST_DIR"), "/../.."))
}

/// Writes a status line to stderr.
pub(crate) fn report(line: fmt::Arguments<'_>) {
    let _ = writeln!(io::stderr(), "{line}");
}

/// A single command executed from the workspace root.
pub(crate) struct Step {
    command: Command,
}

impl Step {
    /// Creates a step running `program` with `args`.
    pub(crate) fn new<I, S>(program: &str, args: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: AsRef<OsStr>,
    {
        let mut command = Command::new(program);
        command.args(args).current_dir(workspace_root());
        Self { command }
    }

    /// Creates a step running `cargo` with `args`.
    pub(crate) fn cargo<I, S>(args: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: AsRef<OsStr>,
    {
        Self::new("cargo", args)
    }

    /// Appends extra arguments to the command.
    #[must_use]
    pub(crate) fn args<I, S>(mut self, args: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: AsRef<OsStr>,
    {
        self.command.args(args);
        self
    }

    /// Sets an environment variable on the child process.
    #[must_use]
    pub(crate) fn env(mut self, key: &str, value: &str) -> Self {
        self.command.env(key, value);
        self
    }

    /// Echoes the command and runs it, failing if it exits non-zero.
    pub(crate) fn run(mut self) -> Result<(), TaskError> {
        let line = self.to_string();
        report(format_args!("$ {line}"));
        match self.command.status() {
            Ok(status) if status.success() => Ok(()),
            Ok(status) => Err(TaskError::Failed {
                command: line,
                status,
            }),
            Err(source) => Err(TaskError::Spawn {
                command: line,
                source,
            }),
        }
    }

    /// Runs the command silently and returns captured stdout if it succeeded.
    pub(crate) fn output_stdout(mut self) -> Result<String, TaskError> {
        let line = self.to_string();
        report(format_args!("$ {line}"));
        let output = self.command.output().map_err(|source| TaskError::Spawn {
            command: line.clone(),
            source,
        })?;
        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            if !stderr.trim().is_empty() {
                report(format_args!("{stderr}"));
            }
            return Err(TaskError::Failed {
                command: line,
                status: output.status,
            });
        }
        String::from_utf8(output.stdout).map_err(|err| {
            TaskError::HostTriple(format!("command output was not valid UTF-8: {err}"))
        })
    }

    /// Runs the command quietly and returns whether it exited with status 0.
    pub(crate) fn succeeds_quietly(mut self) -> bool {
        self.command
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        self.command.status().is_ok_and(|status| status.success())
    }
}

impl fmt::Display for Step {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (key, value) in self.command.get_envs() {
            if let Some(value) = value {
                write!(f, "{}={} ", key.display(), quoted(value))?;
            }
        }
        write!(f, "{}", self.command.get_program().display())?;
        for arg in self.command.get_args() {
            write!(f, " {}", quoted(arg))?;
        }
        Ok(())
    }
}

fn quoted(word: &OsStr) -> String {
    let word = word.display().to_string();
    let plain = !word.is_empty()
        && word
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"-_./:=@,+%".contains(&byte));
    if plain {
        word
    } else {
        format!("'{}'", word.replace('\'', r"'\''"))
    }
}
