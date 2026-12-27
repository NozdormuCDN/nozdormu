#![forbid(unsafe_code)]
//! Pure-Rust MaxMind `MMDB` v2 reader/builder, `CIDR`/`ASN` radix override trie,
//! lock-free `ArcSwap` geo-engine, and `Haversine` spherical distance.

mod cidr;
pub mod engine;
pub mod error;
pub mod mmdb;
pub mod radix;

pub use engine::{GeoEngine, GeoLookupRef, GeoLookupResult, GeoState, haversine_km};
pub use error::GeoError;
pub use mmdb::{
    GeoLocation, GeoLocationRef, MmdbBuilder, MmdbEntry, MmdbMetadata, MmdbReader, MmdbValue,
};
pub use radix::{GeoOverrideEntry, OverrideRadixTrie};
