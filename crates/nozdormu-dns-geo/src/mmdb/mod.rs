//! Pure-Rust MaxMind `.mmdb` v2 reader, deterministic builder, and schema types.

mod builder;
mod reader;
#[cfg(test)]
mod tests;
pub(crate) mod types;

pub use builder::MmdbBuilder;
pub use reader::MmdbReader;
pub use types::{GeoLocation, GeoLocationRef, MmdbEntry, MmdbMetadata, MmdbValue};
