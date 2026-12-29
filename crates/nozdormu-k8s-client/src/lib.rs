#![forbid(unsafe_code)]
//! Minimal pure-safe-Rust Kubernetes API client built exclusively on `hyper 1.13` and
//! `tokio-rustls` (`aws-lc-rs`), reusable across `nozdormu-gateway-k8s`, `nozdormu-dns`, and
//! `nozdormu-k8s-ctrl`.

mod client;
mod config;
mod error;
mod lease;
mod reflector;
mod status;
mod types;

pub use client::{KubeClient, WatchStream};
pub use config::{
    DEFAULT_CREDENTIAL_RELOAD_INTERVAL, DEFAULT_REQUEST_TIMEOUT, KubeAuthMode, KubeCaSource,
    KubeClientConfig,
};
pub use error::KubeError;
pub use lease::{LeaseConfig, LeaseElector, LeaseHandle, LeaseTerm};
pub use reflector::{ObjectKey, Reflector, ReflectorChange, ReflectorStore};
pub use status::StatusDeduplicator;
pub use types::{
    Condition, KubeList, KubeResource, KubeStatusObject, Lease, LeaseSpec, ListMeta, ObjectMeta,
    OwnerReference, WatchEvent,
};
