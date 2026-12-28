#![forbid(unsafe_code)]
#![doc = "Registration receipts and authenticated WatchHub sessions for Edge and DNS."]

#[cfg(feature = "client")]
mod client;
#[cfg(feature = "client")]
pub use client::{
    Client, Error, ParsedEndpoint, Watch, WatchFrame, build_server_auth_client_config,
    bytes_to_hex, send_frame, write_atomic,
};
mod registration;
pub use registration::{
    CredentialKind, MESH_SERVER_NAME, NodeCertificate, NodeRequest, Registration,
};
