//! CLI entrypoint for the open-source `nozdormu-edge` binary.

use std::process::ExitCode;

use mimalloc::MiMalloc;
use nozdormu_edge::{EdgeExtensions, run_cli_with_extensions};

#[global_allocator]
static GLOBAL: MiMalloc = MiMalloc;

fn main() -> ExitCode {
    run_cli_with_extensions(EdgeExtensions::default())
}
