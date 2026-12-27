#![forbid(unsafe_code)]
//! Internal post-quantum ML-DSA Cluster CA, single-use edge node enrollment, certificate
//! renewal, and mTLS peer identity verification for NozdormuCDN.

use std::fmt;
use std::net::IpAddr;
use std::str::FromStr;
use std::sync::Arc;

use nozdormu_ctrl_store::{
    ClusterCaState, CreateJoinToken, CtrlStore, EnvelopeCipher, SecretAad, StoreError,
    bytes_to_hex, now_unix_ms, random_bytes, sha256_bytes,
};
use nozdormu_proto::{EnrollResponse, JoinTokenInfo, NodeId, SecretText};
use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa,
    Issuer, KeyIdMethod, KeyPair, KeyUsagePurpose, PKCS_ECDSA_P256_SHA256, PKCS_ML_DSA_65,
    PKCS_ML_DSA_87, SanType, SignatureAlgorithm, string::Ia5String,
};
use rustls::RootCertStore;
use rustls::server::WebPkiClientVerifier;
use rustls::server::danger::ClientCertVerifier;
use rustls_pki_types::CertificateDer;
use rustls_pki_types::pem::PemObject as _;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use time::{Duration, OffsetDateTime};
use x509_parser::extensions::{GeneralName, ParsedExtension};
use zeroize::Zeroizing;

/// Canonical URI SAN prefix encoding an edge node's [`NodeId`].
pub const NODE_URI_SAN_PREFIX: &str = "urn:nozdormu:node:";

const OID_ML_DSA_65: &str = "2.16.840.1.101.3.4.3.18";
const OID_ML_DSA_87: &str = "2.16.840.1.101.3.4.3.19";
const OID_EC_PUBLIC_KEY: &str = "1.2.840.10045.2.1";
const OID_ECDSA_SHA256: &str = "1.2.840.10045.4.3.2";

/// Signature algorithm used for Cluster Root CA, Hub TLS server certificates, and Edge node
/// mTLS identity certificates.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ClusterCertAlgorithm {
    /// FIPS 204 ML-DSA-87 (default for Cluster Root CA).
    #[default]
    MlDsa87,
    /// FIPS 204 ML-DSA-65 (default for Hub server and Edge node leaf certificates).
    MlDsa65,
    /// Legacy classical ECDSA P-256 (retained for compatibility and regression testing).
    EcdsaP256,
}

impl ClusterCertAlgorithm {
    /// Returns the canonical kebab-case identifier for this algorithm.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::MlDsa87 => "ml-dsa-87",
            Self::MlDsa65 => "ml-dsa-65",
            Self::EcdsaP256 => "ecdsa-p256",
        }
    }

    /// Returns the corresponding `rcgen` signature algorithm descriptor.
    #[must_use]
    pub const fn rcgen_algorithm(self) -> &'static SignatureAlgorithm {
        match self {
            Self::MlDsa87 => &PKCS_ML_DSA_87,
            Self::MlDsa65 => &PKCS_ML_DSA_65,
            Self::EcdsaP256 => &PKCS_ECDSA_P256_SHA256,
        }
    }
}

impl fmt::Display for ClusterCertAlgorithm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for ClusterCertAlgorithm {
    type Err = PkiError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "ml-dsa-87" => Ok(Self::MlDsa87),
            "ml-dsa-65" => Ok(Self::MlDsa65),
            "ecdsa-p256" | "ec-p256" => Ok(Self::EcdsaP256),
            _ => Err(PkiError::UnsupportedAlgorithm(s.to_owned())),
        }
    }
}

/// Errors returned by [`ClusterCa`] and edge mTLS verification helpers.
#[derive(Debug, Error)]
pub enum PkiError {
    /// Control-plane store or AEAD cipher error.
    #[error(transparent)]
    Store(#[from] StoreError),

    /// X.509 certificate or key generation error (`rcgen`).
    #[error("certificate generation error: {0}")]
    Rcgen(#[from] rcgen::Error),

    /// X.509 certificate parsing or verification error.
    #[error("invalid X.509 certificate: {0}")]
    InvalidCertificate(String),

    /// `rustls` verifier or provider setup error.
    #[error("TLS configuration error: {0}")]
    Tls(String),

    /// Unsupported or unrecognized cluster certificate signature algorithm.
    #[error("unsupported cluster certificate algorithm `{0}`")]
    UnsupportedAlgorithm(String),

    /// Invalid `NodeId` supplied for enrollment or certificate issuance.
    #[error("invalid node identifier `{0}`")]
    InvalidNodeId(String),

    /// Attempted to renew a certificate for a node that has not been enrolled.
    #[error("node `{0}` is not enrolled")]
    NodeNotEnrolled(NodeId),
}

/// Configuration parameters for [`ClusterCa::load_or_init`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClusterCaConfig {
    /// Common Name (`CN`) placed on the internal Cluster Root CA certificate.
    pub ca_common_name: String,
    /// Root CA certificate validity duration in days.
    pub ca_validity_days: u32,
    /// Edge leaf mTLS certificate validity duration in days.
    pub leaf_validity_days: u32,
    /// Signature algorithm used when generating a fresh Cluster Root CA (default: `ML-DSA-87`).
    pub ca_algorithm: ClusterCertAlgorithm,
    /// Signature algorithm used for Hub TLS server certificates signed by this CA (default: `ML-DSA-65`).
    pub hub_cert_algorithm: ClusterCertAlgorithm,
    /// Signature algorithm used for Edge node mTLS leaf certificates (default: `ML-DSA-65`).
    pub node_cert_algorithm: ClusterCertAlgorithm,
}

impl Default for ClusterCaConfig {
    fn default() -> Self {
        Self {
            ca_common_name: "NozdormuCDN Cluster Root CA".to_owned(),
            ca_validity_days: 3650,
            leaf_validity_days: 90,
            ca_algorithm: ClusterCertAlgorithm::MlDsa87,
            hub_cert_algorithm: ClusterCertAlgorithm::MlDsa65,
            node_cert_algorithm: ClusterCertAlgorithm::MlDsa65,
        }
    }
}

/// Newly issued single-use join token returned to an operator or CLI.
#[derive(Clone, PartialEq, Eq)]
pub struct IssuedJoinToken {
    /// Public metadata stored in [`CtrlStore`].
    pub info: JoinTokenInfo,
    /// Raw bearer join token secret (redacted in `Debug`, zeroized on drop).
    pub raw_token: SecretText,
}

impl fmt::Debug for IssuedJoinToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IssuedJoinToken")
            .field("info", &self.info)
            .field("raw_token", &"[REDACTED]")
            .finish()
    }
}

/// Edge node identity credentials issued by [`ClusterCa::enroll_node`].
#[derive(Clone, PartialEq, Eq)]
pub struct EnrolledIdentity {
    /// Internal cluster root CA certificate in PEM format.
    pub cluster_ca_pem: String,
    /// Signed edge mTLS leaf certificate in PEM format.
    pub node_cert_pem: String,
    /// Edge mTLS leaf private key (PKCS#8 PEM, redacted in `Debug`, zeroized on drop).
    pub node_key_pem: SecretText,
    /// Leaf certificate `notAfter` timestamp in Unix seconds.
    pub not_after_unix: i64,
}

impl EnrolledIdentity {
    /// Converts into wire [`EnrollResponse`] DTO for `POST /hub/v1/enroll`.
    #[must_use]
    pub fn into_enroll_response(self) -> EnrollResponse {
        EnrollResponse {
            cluster_ca_pem: self.cluster_ca_pem,
            node_cert_pem: self.node_cert_pem,
            node_key_pem: self.node_key_pem.expose_secret().to_owned(),
        }
    }
}

impl fmt::Debug for EnrolledIdentity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EnrolledIdentity")
            .field("cluster_ca_pem_len", &self.cluster_ca_pem.len())
            .field("node_cert_pem_len", &self.node_cert_pem.len())
            .field("node_key_pem", &"[REDACTED]")
            .field("not_after_unix", &self.not_after_unix)
            .finish()
    }
}

/// Rotated edge node leaf certificate returned by [`ClusterCa::renew_node_cert`].
#[derive(Clone, PartialEq, Eq)]
pub struct RenewedNodeCert {
    /// New leaf certificate PEM.
    pub chain_pem: String,
    /// New leaf private key PEM (redacted in `Debug`, zeroized on drop).
    pub key_pem: SecretText,
    /// New leaf certificate `notAfter` timestamp in Unix seconds.
    pub not_after_unix: i64,
}

impl fmt::Debug for RenewedNodeCert {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RenewedNodeCert")
            .field("chain_pem_len", &self.chain_pem.len())
            .field("key_pem", &"[REDACTED]")
            .field("not_after_unix", &self.not_after_unix)
            .finish()
    }
}

/// Hub TLS server certificate chain and private key signed by [`ClusterCa`].
#[derive(Clone, PartialEq, Eq)]
pub struct SignedServerCert {
    /// Server leaf certificate followed by the Cluster Root CA certificate in PEM format.
    pub chain_pem: String,
    /// Server private key in PKCS#8 PEM format (redacted in `Debug`, zeroized on drop).
    pub key_pem: SecretText,
    /// Server leaf certificate `notAfter` timestamp in Unix seconds.
    pub not_after_unix: i64,
}

impl fmt::Debug for SignedServerCert {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SignedServerCert")
            .field("chain_pem_len", &self.chain_pem.len())
            .field("key_pem", &"[REDACTED]")
            .field("not_after_unix", &self.not_after_unix)
            .finish()
    }
}

/// Internal post-quantum ML-DSA Cluster Root CA backed by [`CtrlStore`] and [`EnvelopeCipher`]
/// (with backward-compatible loading of persisted ECDSA P-256 CA state).
pub struct ClusterCa {
    store: Arc<dyn CtrlStore>,
    ca_cert_pem: String,
    ca_cert_der: CertificateDer<'static>,
    ca_key_pem: Zeroizing<String>,
    config: ClusterCaConfig,
}

impl fmt::Debug for ClusterCa {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ClusterCa")
            .field("ca_cert_pem_len", &self.ca_cert_pem.len())
            .field("config", &self.config)
            .finish_non_exhaustive()
    }
}

impl ClusterCa {
    /// Loads an existing encrypted Cluster Root CA from `store` (including legacy ECDSA P-256
    /// state), or atomically generates and persists a fresh root CA using `config.ca_algorithm`
    /// (default: `ML-DSA-87`) if none exists yet.
    ///
    /// # Errors
    ///
    /// Returns [`PkiError`] if store I/O, AEAD decryption/encryption, or key generation fails.
    pub async fn load_or_init(
        store: Arc<dyn CtrlStore>,
        cipher: Arc<EnvelopeCipher>,
        config: ClusterCaConfig,
    ) -> Result<Self, PkiError> {
        let state = if let Some(existing) = store.get_cluster_ca().await? {
            existing
        } else {
            let fresh = Self::generate_ca_state(&cipher, &config)?;
            store.save_cluster_ca_if_absent(fresh).await?
        };

        let ca_key_secret = cipher.open_text(SecretAad::cluster_ca(), &state.encrypted_ca_key)?;
        let ca_key_pem = Zeroizing::new(ca_key_secret.expose_secret().to_owned());

        // Validate CA keypair + certificate parse cleanly on boot (supports ML-DSA and legacy ECDSA).
        let key_pair = KeyPair::from_pem(&ca_key_pem)?;
        let _issuer = Issuer::from_ca_cert_pem(&state.ca_cert_pem, key_pair)?;
        let ca_cert_der = CertificateDer::from_pem_slice(state.ca_cert_pem.as_bytes())
            .map_err(|e| PkiError::InvalidCertificate(format!("invalid CA PEM: {e}")))?;

        Ok(Self {
            store,
            ca_cert_pem: state.ca_cert_pem,
            ca_cert_der,
            ca_key_pem,
            config,
        })
    }

    /// Alias of [`ClusterCa::load_or_init`] taking an explicit [`ClusterCaConfig`].
    ///
    /// # Errors
    ///
    /// Same as [`ClusterCa::load_or_init`].
    pub async fn load_or_init_with_config(
        store: Arc<dyn CtrlStore>,
        cipher: Arc<EnvelopeCipher>,
        config: ClusterCaConfig,
    ) -> Result<Self, PkiError> {
        Self::load_or_init(store, cipher, config).await
    }

    /// Returns a copy of this [`ClusterCa`] handle with updated [`ClusterCaConfig`] settings
    /// (for leaf/hub issuance algorithms and validity durations).
    #[must_use]
    pub fn with_config(mut self, config: ClusterCaConfig) -> Self {
        self.config = config;
        self
    }

    /// Returns the active [`ClusterCaConfig`].
    #[must_use]
    pub const fn config(&self) -> &ClusterCaConfig {
        &self.config
    }

    fn generate_ca_state(
        cipher: &EnvelopeCipher,
        config: &ClusterCaConfig,
    ) -> Result<ClusterCaState, PkiError> {
        let key_pair = Zeroizing::new(KeyPair::generate_for(
            config.ca_algorithm.rcgen_algorithm(),
        )?);
        let now = OffsetDateTime::now_utc();
        let mut params = CertificateParams::default();
        params.distinguished_name = DistinguishedName::new();
        params
            .distinguished_name
            .push(DnType::CommonName, &config.ca_common_name);
        params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
        params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        params.key_identifier_method = KeyIdMethod::Sha256;
        params.not_before = now - Duration::minutes(5);
        params.not_after = now + Duration::days(i64::from(config.ca_validity_days.max(1)));

        let ca_cert = params.self_signed(&*key_pair)?;
        let ca_cert_pem = ca_cert.pem();
        let ca_key_pem = SecretText::new(key_pair.serialize_pem());
        let encrypted_ca_key = cipher.seal_text(SecretAad::cluster_ca(), &ca_key_pem)?;

        Ok(ClusterCaState {
            ca_cert_pem,
            encrypted_ca_key,
            created_at_ms: now_unix_ms(),
        })
    }

    /// Returns the Cluster Root CA certificate in PEM format.
    #[must_use]
    pub fn ca_cert_pem(&self) -> &str {
        &self.ca_cert_pem
    }

    /// Returns the Cluster Root CA certificate in DER format.
    #[must_use]
    pub fn ca_cert_der(&self) -> &CertificateDer<'static> {
        &self.ca_cert_der
    }

    /// Builds a `rustls::RootCertStore` containing only this Cluster Root CA.
    ///
    /// # Errors
    ///
    /// Returns [`PkiError::InvalidCertificate`] if adding the CA certificate fails.
    pub fn root_cert_store(&self) -> Result<RootCertStore, PkiError> {
        let mut roots = RootCertStore::empty();
        roots
            .add(self.ca_cert_der.clone())
            .map_err(|e| PkiError::InvalidCertificate(format!("failed to add root CA: {e}")))?;
        Ok(roots)
    }

    /// Builds a strict `rustls` [`ClientCertVerifier`] bound to
    /// [`nozdormu_proto::tls::cluster_mtls_provider`] that accepts only client certificates signed
    /// by this [`ClusterCa`].
    ///
    /// # Errors
    ///
    /// Returns [`PkiError::Tls`] if constructing the `WebPkiClientVerifier` fails.
    pub fn client_cert_verifier(&self) -> Result<Arc<dyn ClientCertVerifier>, PkiError> {
        let roots = Arc::new(self.root_cert_store()?);
        let provider = nozdormu_proto::tls::cluster_mtls_provider();
        WebPkiClientVerifier::builder_with_provider(roots, provider)
            .build()
            .map_err(|e| PkiError::Tls(format!("failed to build mTLS client verifier: {e}")))
    }

    /// Alias of [`ClusterCa::client_cert_verifier`] using
    /// [`nozdormu_proto::tls::cluster_mtls_provider`].
    ///
    /// # Errors
    ///
    /// Returns [`PkiError::Tls`] if constructing the `WebPkiClientVerifier` fails.
    pub fn build_client_verifier(&self) -> Result<Arc<dyn ClientCertVerifier>, PkiError> {
        self.client_cert_verifier()
    }

    /// Generates and persists a new single-use time-limited enrollment join token.
    ///
    /// # Errors
    ///
    /// Returns [`PkiError::Store`] if CSPRNG generation or persistence fails.
    pub async fn issue_join_token(
        &self,
        node_id: Option<NodeId>,
        ttl_secs: u64,
    ) -> Result<IssuedJoinToken, PkiError> {
        if let Some(ref nid) = node_id {
            validate_node_id(nid)?;
        }
        let now_ms = now_unix_ms();
        let token_id = format!("jt_{}", bytes_to_hex(&random_bytes::<12>()?));
        let raw_secret = format!("noz_join_{}", bytes_to_hex(&random_bytes::<24>()?));
        let token_sha256 = sha256_bytes(raw_secret.as_bytes());
        let expires_at_ms = now_ms.saturating_add(ttl_secs.saturating_mul(1000));

        let info = self
            .store
            .create_join_token(CreateJoinToken {
                token_id,
                token_sha256,
                node_id,
                created_at_ms: now_ms,
                expires_at_ms,
            })
            .await?;

        Ok(IssuedJoinToken {
            info,
            raw_token: SecretText::new(raw_secret),
        })
    }

    /// Atomically verifies and consumes `raw_join_token` in [`CtrlStore`], enrolls `node_id`,
    /// and signs an mTLS client leaf certificate using `config.node_cert_algorithm` (default:
    /// `ML-DSA-65`).
    ///
    /// # Errors
    ///
    /// Returns [`PkiError`] if `node_id` is invalid, the join token is missing/used/expired/mismatched,
    /// or certificate signing fails.
    pub async fn enroll_node(
        &self,
        node_id: &NodeId,
        raw_join_token: &str,
    ) -> Result<EnrolledIdentity, PkiError> {
        self.enroll_node_at(node_id, raw_join_token, now_unix_ms())
            .await
    }

    /// Deterministic timestamp variant of [`ClusterCa::enroll_node`] for time-controlled tests.
    ///
    /// # Errors
    ///
    /// Same as [`ClusterCa::enroll_node`].
    pub async fn enroll_node_at(
        &self,
        node_id: &NodeId,
        raw_join_token: &str,
        now_ms: u64,
    ) -> Result<EnrolledIdentity, PkiError> {
        validate_node_id(node_id)?;
        let _consumed = self
            .store
            .consume_join_token_and_enroll(raw_join_token, node_id, now_ms)
            .await?;

        let signed = self.sign_leaf_cert(node_id)?;
        if let Some(mut status) = self.store.get_node(node_id).await? {
            status.cert_not_after_unix = Some(signed.not_after_unix);
            self.store.upsert_node_status(status).await?;
        }

        Ok(EnrolledIdentity {
            cluster_ca_pem: self.ca_cert_pem.clone(),
            node_cert_pem: signed.chain_pem,
            node_key_pem: signed.key_pem,
            not_after_unix: signed.not_after_unix,
        })
    }

    /// Issues a fresh mTLS leaf certificate for an already-enrolled `node_id` and updates its
    /// stored `cert_not_after_unix`.
    ///
    /// # Errors
    ///
    /// Returns [`PkiError::NodeNotEnrolled`] if `node_id` is not registered, or [`PkiError`] on
    /// signing or persistence failure.
    pub async fn renew_node_cert(&self, node_id: &NodeId) -> Result<RenewedNodeCert, PkiError> {
        validate_node_id(node_id)?;
        let Some(mut status) = self.store.get_node(node_id).await? else {
            return Err(PkiError::NodeNotEnrolled(node_id.clone()));
        };
        let renewed = self.sign_leaf_cert(node_id)?;
        status.cert_not_after_unix = Some(renewed.not_after_unix);
        self.store.upsert_node_status(status).await?;
        Ok(renewed)
    }

    /// Signs a Hub TLS server certificate (`ServerAuth` EKU) under this Cluster Root CA using
    /// `config.hub_cert_algorithm` (default: `ML-DSA-65`).
    ///
    /// # Errors
    ///
    /// Returns [`PkiError`] if key generation, SAN parsing, or signing fails.
    pub fn sign_server_cert(
        &self,
        common_name: &str,
        subject_alt_names: &[String],
        validity_days: u32,
    ) -> Result<SignedServerCert, PkiError> {
        self.sign_server_cert_with_algorithm(
            common_name,
            subject_alt_names,
            validity_days,
            self.config.hub_cert_algorithm,
        )
    }

    /// Signs a Hub TLS server certificate (`ServerAuth` EKU) under this Cluster Root CA using
    /// an explicit [`ClusterCertAlgorithm`].
    ///
    /// # Errors
    ///
    /// Returns [`PkiError`] if key generation, SAN parsing, or signing fails.
    pub fn sign_server_cert_with_algorithm(
        &self,
        common_name: &str,
        subject_alt_names: &[String],
        validity_days: u32,
        algorithm: ClusterCertAlgorithm,
    ) -> Result<SignedServerCert, PkiError> {
        let ca_key = KeyPair::from_pem(&self.ca_key_pem)?;
        let issuer = Issuer::from_ca_cert_pem(&self.ca_cert_pem, ca_key)?;

        let leaf_key = Zeroizing::new(KeyPair::generate_for(algorithm.rcgen_algorithm())?);
        let now = OffsetDateTime::now_utc();
        let not_before = now - Duration::minutes(5);
        let not_after = now + Duration::days(i64::from(validity_days.max(1)));

        let mut params = CertificateParams::default();
        params.distinguished_name = DistinguishedName::new();
        params
            .distinguished_name
            .push(DnType::CommonName, common_name);
        params.is_ca = IsCa::NoCa;
        params.key_usages = vec![
            KeyUsagePurpose::DigitalSignature,
            KeyUsagePurpose::KeyEncipherment,
        ];
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        params.use_authority_key_identifier_extension = true;
        params.key_identifier_method = KeyIdMethod::Sha256;
        params.not_before = not_before;
        params.not_after = not_after;

        for san in subject_alt_names {
            let trimmed = san.trim();
            if trimmed.is_empty() {
                continue;
            }
            if let Ok(ip) = trimmed.parse::<IpAddr>() {
                params.subject_alt_names.push(SanType::IpAddress(ip));
            } else {
                let dns = Ia5String::try_from(trimmed).map_err(PkiError::Rcgen)?;
                params.subject_alt_names.push(SanType::DnsName(dns));
            }
        }

        let leaf_cert = params.signed_by(&*leaf_key, &issuer)?;
        let chain_pem = format!("{}\n{}", leaf_cert.pem(), self.ca_cert_pem);
        Ok(SignedServerCert {
            chain_pem,
            key_pem: SecretText::new(leaf_key.serialize_pem()),
            not_after_unix: not_after.unix_timestamp(),
        })
    }

    fn sign_leaf_cert(&self, node_id: &NodeId) -> Result<RenewedNodeCert, PkiError> {
        let ca_key = KeyPair::from_pem(&self.ca_key_pem)?;
        let issuer = Issuer::from_ca_cert_pem(&self.ca_cert_pem, ca_key)?;

        let leaf_key = Zeroizing::new(KeyPair::generate_for(
            self.config.node_cert_algorithm.rcgen_algorithm(),
        )?);
        let now = OffsetDateTime::now_utc();
        let not_before = now - Duration::minutes(5);
        let not_after = now + Duration::days(i64::from(self.config.leaf_validity_days.max(1)));

        let mut params = CertificateParams::default();
        params.distinguished_name = DistinguishedName::new();
        params
            .distinguished_name
            .push(DnType::CommonName, node_id.as_str());
        params.is_ca = IsCa::NoCa;
        params.key_usages = vec![
            KeyUsagePurpose::DigitalSignature,
            KeyUsagePurpose::KeyEncipherment,
        ];
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
        params.use_authority_key_identifier_extension = true;
        params.key_identifier_method = KeyIdMethod::Sha256;
        params.not_before = not_before;
        params.not_after = not_after;

        let uri_san = format!("{NODE_URI_SAN_PREFIX}{}", node_id.as_str());
        params.subject_alt_names.push(SanType::URI(
            Ia5String::try_from(uri_san.as_str()).map_err(PkiError::Rcgen)?,
        ));
        if is_valid_dns_san(node_id.as_str())
            && let Ok(dns) = Ia5String::try_from(node_id.as_str())
        {
            params.subject_alt_names.push(SanType::DnsName(dns));
        }

        let leaf_cert = params.signed_by(&*leaf_key, &issuer)?;
        Ok(RenewedNodeCert {
            chain_pem: leaf_cert.pem(),
            key_pem: SecretText::new(leaf_key.serialize_pem()),
            not_after_unix: not_after.unix_timestamp(),
        })
    }
}

/// Parses a DER-encoded X.509 certificate and returns its `notAfter` timestamp in Unix seconds.
///
/// Works for both post-quantum ML-DSA and classical ECDSA certificates without invoking
/// `x509_parser::verify::verify_signature`.
///
/// # Errors
///
/// Returns [`PkiError::InvalidCertificate`] if the DER payload cannot be parsed.
pub fn parse_cert_not_after_unix(der_cert: &[u8]) -> Result<i64, PkiError> {
    let (_, cert) = x509_parser::parse_x509_certificate(der_cert)
        .map_err(|e| PkiError::InvalidCertificate(format!("failed to parse X.509 DER: {e}")))?;
    Ok(cert.validity().not_after.to_datetime().unix_timestamp())
}

/// Detects the [`ClusterCertAlgorithm`] from a DER-encoded X.509 certificate's Subject Public
/// Key Info (SPKI) or signature algorithm OID.
///
/// # Errors
///
/// Returns [`PkiError::InvalidCertificate`] if the certificate cannot be parsed, or
/// [`PkiError::UnsupportedAlgorithm`] if the OID is not one of the supported cluster algorithms.
pub fn detect_cert_algorithm(der_cert: &[u8]) -> Result<ClusterCertAlgorithm, PkiError> {
    let (_, cert) = x509_parser::parse_x509_certificate(der_cert)
        .map_err(|e| PkiError::InvalidCertificate(format!("failed to parse X.509 DER: {e}")))?;
    let spki_oid = cert.public_key().algorithm.algorithm.to_id_string();
    match spki_oid.as_str() {
        OID_ML_DSA_87 => Ok(ClusterCertAlgorithm::MlDsa87),
        OID_ML_DSA_65 => Ok(ClusterCertAlgorithm::MlDsa65),
        OID_EC_PUBLIC_KEY => Ok(ClusterCertAlgorithm::EcdsaP256),
        _ => {
            let sig_oid = cert.signature_algorithm.algorithm.to_id_string();
            match sig_oid.as_str() {
                OID_ML_DSA_87 => Ok(ClusterCertAlgorithm::MlDsa87),
                OID_ML_DSA_65 => Ok(ClusterCertAlgorithm::MlDsa65),
                OID_ECDSA_SHA256 => Ok(ClusterCertAlgorithm::EcdsaP256),
                _ => Err(PkiError::UnsupportedAlgorithm(format!(
                    "spki={spki_oid}, sig={sig_oid}"
                ))),
            }
        }
    }
}

/// Validates a DER-encoded edge peer leaf certificate and extracts its authenticated [`NodeId`]
/// from the certificate's Subject Alternative Name (SAN) extension.
///
/// Requires `clientAuth` Extended Key Usage when EKU is present, and accepts either the canonical
/// `urn:nozdormu:node:<node_id>` URI SAN or a single DNS SAN fallback.
///
/// # Errors
///
/// Returns [`PkiError::InvalidCertificate`] if the certificate cannot be parsed, lacks
/// `clientAuth` EKU, or has missing/ambiguous node SAN entries.
pub fn verify_edge_peer_san(der_cert: &[u8]) -> Result<NodeId, PkiError> {
    let (_, cert) = x509_parser::parse_x509_certificate(der_cert)
        .map_err(|e| PkiError::InvalidCertificate(format!("failed to parse leaf DER: {e}")))?;

    let mut has_client_auth = false;
    let mut saw_eku = false;
    for ext in cert.extensions() {
        if let ParsedExtension::ExtendedKeyUsage(eku) = ext.parsed_extension() {
            saw_eku = true;
            if eku.client_auth || eku.any {
                has_client_auth = true;
            }
        }
    }
    if !saw_eku || !has_client_auth {
        return Err(PkiError::InvalidCertificate(
            "peer certificate lacks clientAuth Extended Key Usage".to_owned(),
        ));
    }

    let san = cert
        .subject_alternative_name()
        .map_err(|e| PkiError::InvalidCertificate(format!("invalid SAN extension: {e}")))?
        .ok_or_else(|| {
            PkiError::InvalidCertificate("peer certificate has no SAN extension".to_owned())
        })?;

    let mut uri_node: Option<NodeId> = None;
    let mut dns_names: Vec<&str> = Vec::new();
    for gn in &san.value.general_names {
        match gn {
            GeneralName::URI(uri) => {
                if let Some(raw_id) = uri.strip_prefix(NODE_URI_SAN_PREFIX) {
                    let nid = NodeId::new(raw_id);
                    validate_node_id(&nid)?;
                    if uri_node.is_some() {
                        return Err(PkiError::InvalidCertificate(
                            "multiple node URI SANs in peer certificate".to_owned(),
                        ));
                    }
                    uri_node = Some(nid);
                }
            }
            GeneralName::DNSName(dns) => {
                dns_names.push(dns);
            }
            _ => {}
        }
    }

    if let Some(nid) = uri_node {
        for dns in dns_names {
            if dns != nid.as_str() {
                return Err(PkiError::InvalidCertificate(format!(
                    "peer certificate DNS SAN `{dns}` conflicts with node URI `{nid}`"
                )));
            }
        }
        return Ok(nid);
    }

    if dns_names.len() == 1 {
        let nid = NodeId::new(dns_names[0]);
        validate_node_id(&nid)?;
        return Ok(nid);
    }

    Err(PkiError::InvalidCertificate(
        "peer certificate contains no recognizable node SAN".to_owned(),
    ))
}

fn validate_node_id(node_id: &NodeId) -> Result<(), PkiError> {
    let s = node_id.as_str();
    if s.is_empty() || s.len() > 253 {
        return Err(PkiError::InvalidNodeId(s.to_owned()));
    }
    if !s
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err(PkiError::InvalidNodeId(s.to_owned()));
    }
    Ok(())
}

fn is_valid_dns_san(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 253
        && !s.starts_with('.')
        && !s.ends_with('.')
        && s.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}
