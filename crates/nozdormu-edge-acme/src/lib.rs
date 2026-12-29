#![forbid(unsafe_code)]
#![doc = "Lifecycle of local automatic HTTPS at Edge."]

mod error;
mod subsystem;

pub use error::AcmeSubsystemError;
pub use subsystem::AutoTlsSubsystem;
