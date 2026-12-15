//! CI check implementations for `cargo xtask`.

use std::ffi::OsStr;

use crate::policy;
use crate::step::{Step, report};
use crate::task_error::TaskError;

/// Runs `cargo fmt -p <member>...` over workspace members only (or `--check` when `check` is true),
/// without traversing external path dependencies.
pub(crate) fn fmt(check: bool) -> Result<(), TaskError> {
    let members = policy::workspace_member_names()?;
    let mut args = vec!["fmt".to_owned()];
    for member in members {
        args.push("-p".to_owned());
        args.push(member);
    }
    let step = Step::cargo(args);
    if check {
        step.args(["--", "--check"])
    } else {
        step
    }
    .run()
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
