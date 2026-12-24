#![forbid(unsafe_code)]
//! Local TOML/YAML file-watch configuration provider (`--mode file-watch`) for pure-gateway
//! deployments (Caddy / NGINX / `HAProxy` parity).

mod error;
mod schema;
mod watcher;

pub use error::FileProviderError;
pub use schema::{FileCertEntry, FileWafProfileEntry, GatewayFileConfig};
pub use watcher::{FileWatchHandle, FileWatchOptions, FileWatchProvider};
