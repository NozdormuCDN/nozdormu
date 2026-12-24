#![forbid(unsafe_code)]
//! Lazy embedded `lers-core` Auto-TLS subsystem for `nozdormu-edge`.

mod error;
mod subsystem;

pub use error::AcmeSubsystemError;
pub use subsystem::{AutoTlsStore, AutoTlsSubsystem};
