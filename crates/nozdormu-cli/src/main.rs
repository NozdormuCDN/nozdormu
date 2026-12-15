#![forbid(unsafe_code)]
//! Binary entrypoint for `nozdormu-cli`.

use std::io::Write as _;
use std::process::ExitCode;

use clap::Parser as _;
use nozdormu_cli::{Cli, execute_cli};

#[tokio::main]
async fn main() -> ExitCode {
    let cli = Cli::parse();
    let mut out = std::io::stdout().lock();
    match execute_cli(cli, &mut out).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            let mut stderr = std::io::stderr().lock();
            let _ = writeln!(stderr, "error: {err}");
            ExitCode::FAILURE
        }
    }
}
