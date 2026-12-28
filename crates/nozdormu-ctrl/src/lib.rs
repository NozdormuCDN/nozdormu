#![forbid(unsafe_code)]
//! Control-plane daemon library and CLI entrypoint orchestrating `CtrlStore`, `ClusterCa`,
//! `WatchHub`, `AcmeManager`, and `CtrlApiServer` for NozdormuCDN.

pub mod config;
pub mod daemon;
mod services;

pub use config::{
    AcmeConfig, ApiConfig, CtrlConfig, CtrlError, HubConfig, StoreConfig, decode_sha256_hex,
};
pub use daemon::{
    BootstrapTokenInput, BootstrapTokenOutcome, CtrlDaemon, CtrlDaemonHandle,
    bootstrap_admin_token, load_or_generate_kek, load_or_generate_kek_with_kem, open_store,
    wait_for_shutdown_signal,
};
