//! CI check implementations for `cargo xtask`.

use std::collections::HashSet;
use std::ffi::OsStr;

use serde::Deserialize;

use crate::policy;
use crate::step::{Step, report};
use crate::task_error::TaskError;

#[derive(Debug, Deserialize)]
struct WorkspaceMetadata {
    packages: Vec<WorkspacePackage>,
    workspace_members: Vec<String>,
}

#[derive(Debug, Deserialize)]
struct WorkspacePackage {
    id: String,
    name: String,
}

fn workspace_member_names() -> Result<Vec<String>, TaskError> {
    let raw = Step::cargo(["metadata", "--no-deps", "--format-version", "1"]).output_stdout()?;
    let meta: WorkspaceMetadata = serde_json::from_str(&raw).map_err(|source| TaskError::Json {
        context: "cargo metadata --no-deps",
        source,
    })?;
    let member_ids: HashSet<&str> = meta.workspace_members.iter().map(String::as_str).collect();
    let mut names: Vec<String> = meta
        .packages
        .into_iter()
        .filter(|pkg| member_ids.contains(pkg.id.as_str()))
        .map(|pkg| pkg.name)
        .collect();
    names.sort();
    Ok(names)
}

/// Runs `cargo fmt` across workspace members only (avoiding external path dependencies),
/// passing `--check` when `check` is true.
pub(crate) fn fmt(check: bool) -> Result<(), TaskError> {
    let members = workspace_member_names()?;
    let mut step = Step::cargo(["fmt"]);
    for member in &members {
        step = step.args(["-p", member]);
    }
    if check {
        step = step.args(["--", "--check"]);
    }
    step.run()
}

/// Runs `cargo clippy --workspace --all-targets --all-features -- -D warnings`.
pub(crate) fn lint() -> Result<(), TaskError> {
    Step::cargo([
        "clippy",
        "--workspace",
        "--all-targets",
        "--all-features",
        "--",
        "-D",
        "warnings",
    ])
    .run()
}

/// Runs unit, integration, and doc tests across the workspace.
pub(crate) fn test<S: AsRef<OsStr>>(extra_args: &[S]) -> Result<(), TaskError> {
    if Step::cargo(["nextest", "--version"]).succeeds_quietly() {
        Step::cargo(["nextest", "run", "--workspace", "--all-features"])
            .args(extra_args)
            .run()?;
    } else {
        Step::cargo(["test", "--workspace", "--all-features"])
            .args(extra_args)
            .run()?;
    }
    Step::cargo(["test", "--workspace", "--doc", "--all-features"]).run()
}

/// Builds workspace documentation with `RUSTDOCFLAGS="-D warnings"`.
pub(crate) fn doc() -> Result<(), TaskError> {
    Step::cargo(["doc", "--workspace", "--no-deps", "--all-features"])
        .env("RUSTDOCFLAGS", "-D warnings")
        .run()
}

/// Verifies dependency, license, and workspace policies, plus `cargo deny check` when installed.
pub(crate) fn deny() -> Result<(), TaskError> {
    policy::verify_workspace_and_deps()?;
    if Step::cargo(["deny", "--version"]).succeeds_quietly() {
        Step::cargo(["deny", "check"]).run()
    } else {
        report(format_args!(
            "note: `cargo-deny` binary is not installed in PATH; metadata policy checks passed"
        ));
        Ok(())
    }
}

/// Runs all CI checks in order: `fmt --check`, `lint`, `test`, `doc`, and `deny`.
pub(crate) fn ci() -> Result<(), TaskError> {
    fmt(true)?;
    lint()?;
    test::<&str>(&[])?;
    doc()?;
    deny()
}
