#![forbid(unsafe_code)]
#![doc = "Encrypted control-plane persistence, revision streams and leadership."]

mod authority;
mod nodes;
pub use nodes::{NodeCertificate, NodeRequest, NodeUpdate};
mod certificates;
mod upstreams;
pub use certificates::{
    CertificateActivity, CertificateLifecycle, CertificateSamples,
    detect_cert_key_algorithm_from_pem,
};
pub use upstreams::{EncryptedOriginMtls, UpstreamPoolConfig};
pub mod cipher;
pub mod error;
#[cfg(feature = "postgres")]
pub mod pg_store;
pub mod redb_store;
pub mod store;
pub mod types;

pub use cipher::{
    ALG_AES_256_GCM, ALG_ML_KEM_1024_HKDF_SHA384_AES_256_GCM, EnvelopeCipher, SecretAad,
    bytes_to_hex, random_bytes, sha256_bytes, sha256_hex,
};
pub use error::StoreError;
#[cfg(feature = "postgres")]
pub use pg_store::{
    MIGRATION_STATEMENTS, PG_NOTIFY_CHANNEL, PgCtrlStore, PgStoreConfig, PgTlsMode,
    build_rustls_client_config, build_rustls_client_config_with_pqc, migration_sql,
};
pub use redb_store::RedbCtrlStore;
pub use store::{
    CtrlStore, StoreFuture, project_certificate, project_dnssec_key, project_site,
    project_upstream, validate_edge_commit_limits,
};
pub use types::{
    AuthorityScope, AuthorityState, ClusterCaState, CreateJoinToken, DEFAULT_LEADER_LEASE_NAME,
    DeltaResult, DnsDeltaResult, LeaseRecord, MigrationState, SealedIdentity, ServiceCredential,
    StoredAcmeAccountRecord, StoredAcmeCertRecord, StoredApiToken, TrustOverlap, now_unix_ms,
};
