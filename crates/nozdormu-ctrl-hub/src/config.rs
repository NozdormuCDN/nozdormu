//! Explicit configuration types for [`WatchHub`](crate::WatchHub) and [`HubServer`](crate::HubServer).

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use nozdormu_ctrl_pki::ClusterCertAlgorithm;
use nozdormu_proto::SecretText;
use rcgen::{CertificateParams, KeyPair};
use rustls::pki_types::pem::PemObject as _;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use zeroize::Zeroizing;

use crate::error::HubError;

/// Quorum requirement when waiting for edge [`ChallengeAck`](nozdormu_proto::EdgeToCtrlFrame::ChallengeAck)
/// responses from [`WatchHub::broadcast_challenge`](crate::WatchHub::broadcast_challenge).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ChallengeQuorumPolicy {
    /// Require an `ok: true` ACK from every connected edge node; if `0` nodes are connected,
    /// HTTP-01 falls back to the control-plane responder when enabled, while TLS-ALPN-01 returns
    /// [`HubError::NoConnectedNodes`].
    #[default]
    AllConnectedOrHttp01Fallback,
    /// Require an `ok: true` ACK from every connected edge node, failing if `0` nodes are
    /// connected (even for HTTP-01).
    RequireAllConnected,
    /// Require at least `count` successful edge ACKs (`0` permits zero-node fallback).
    AtLeast(usize),
}

/// Configuration for [`WatchHub`](crate::WatchHub).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WatchHubConfig {
    /// Capacity of each per-node outbound `CtrlToEdgeFrame` channel.
    pub outbound_channel_capacity: usize,
    /// Maximum time to wait for edge challenge ACKs.
    pub challenge_ack_timeout: Duration,
    /// Default quorum policy for [`WatchHub::broadcast_challenge`](crate::WatchHub::broadcast_challenge).
    pub challenge_quorum: ChallengeQuorumPolicy,
    /// Fallback polling interval when the underlying [`CtrlStore`](nozdormu_ctrl_store::CtrlStore)
    /// does not emit revision notifications via `subscribe_revisions`.
    pub revision_poll_interval: Duration,
    /// Maximum number of recent `(NodeId, SiteId)` metrics records retained in memory.
    pub max_metrics_entries: usize,
    /// Maximum number of recent WAF OCSF audit events retained in memory.
    pub max_waf_audit_events: usize,
    /// Maximum enrollment JSON body size in bytes (`POST /hub/v1/enroll`).
    pub max_enroll_body_bytes: usize,
}

impl Default for WatchHubConfig {
    fn default() -> Self {
        Self {
            outbound_channel_capacity: 256,
            challenge_ack_timeout: Duration::from_secs(10),
            challenge_quorum: ChallengeQuorumPolicy::AllConnectedOrHttp01Fallback,
            revision_poll_interval: Duration::from_secs(2),
            max_metrics_entries: 4096,
            max_waf_audit_events: 10_000,
            max_enroll_body_bytes: 64 * 1024,
        }
    }
}

/// Server TLS certificate chain and private key presented by [`HubServer`](crate::HubServer).
#[derive(Clone)]
pub struct HubTlsIdentity {
    /// Server certificate chain in PEM format (leaf first).
    pub cert_chain_pem: String,
    /// Server private key in PEM format (redacted in `Debug`, zeroized on drop).
    pub key_pem: SecretText,
}

impl std::fmt::Debug for HubTlsIdentity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HubTlsIdentity")
            .field("cert_chain_pem_len", &self.cert_chain_pem.len())
            .field("key_pem", &"[REDACTED]")
            .finish()
    }
}

impl HubTlsIdentity {
    /// Creates a [`HubTlsIdentity`] from PEM strings.
    #[must_use]
    pub fn from_pem(cert_chain_pem: impl Into<String>, key_pem: SecretText) -> Self {
        Self {
            cert_chain_pem: cert_chain_pem.into(),
            key_pem,
        }
    }

    /// Generates an ephemeral self-signed ML-DSA-65 server identity covering `subject_alt_names`
    /// (for example `["localhost", "127.0.0.1"]`).
    ///
    /// # Errors
    ///
    /// Returns [`HubError::Tls`] if key generation or certificate signing fails.
    pub fn generate_self_signed(subject_alt_names: Vec<String>) -> Result<Self, HubError> {
        Self::generate_self_signed_with_algorithm(subject_alt_names, ClusterCertAlgorithm::MlDsa65)
    }

    /// Generates an ephemeral self-signed server identity using the specified
    /// [`ClusterCertAlgorithm`] covering `subject_alt_names`.
    ///
    /// # Errors
    ///
    /// Returns [`HubError::Tls`] if key generation or certificate signing fails.
    pub fn generate_self_signed_with_algorithm(
        subject_alt_names: Vec<String>,
        algorithm: ClusterCertAlgorithm,
    ) -> Result<Self, HubError> {
        let key_pair = Zeroizing::new(
            KeyPair::generate_for(algorithm.rcgen_algorithm())
                .map_err(|e| HubError::Tls(format!("failed to generate hub TLS key: {e}")))?,
        );
        let params = CertificateParams::new(subject_alt_names)
            .map_err(|e| HubError::Tls(format!("invalid hub SAN parameters: {e}")))?;
        let cert = params
            .self_signed(&*key_pair)
            .map_err(|e| HubError::Tls(format!("failed to self-sign hub TLS cert: {e}")))?;
        Ok(Self {
            cert_chain_pem: cert.pem(),
            key_pem: SecretText::new(key_pair.serialize_pem()),
        })
    }

    pub(crate) fn parse_rustls_parts(
        &self,
    ) -> Result<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>), HubError> {
        let certs = CertificateDer::pem_slice_iter(self.cert_chain_pem.as_bytes())
            .collect::<Result<Vec<CertificateDer<'static>>, _>>()
            .map_err(|e| HubError::Tls(format!("invalid hub server certificate PEM: {e}")))?;
        if certs.is_empty() {
            return Err(HubError::Tls(
                "hub server certificate chain PEM is empty".to_owned(),
            ));
        }
        let key = PrivateKeyDer::from_pem_slice(self.key_pem.as_bytes())
            .map_err(|e| HubError::Tls(format!("invalid hub server private key PEM: {e}")))?;
        Ok((certs, key))
    }
}

/// Network and TLS listener configuration for [`HubServer`](crate::HubServer).
#[derive(Debug, Clone)]
pub struct HubServerConfig {
    /// Server-TLS address serving `POST /hub/v1/enroll` (without requiring a client cert) and
    /// `GET /.well-known/acme-challenge/<token>`.
    pub enroll_addr: SocketAddr,
    /// Strict mTLS HTTP/2 address serving `POST /hub/v1/stream`.
    pub mtls_addr: SocketAddr,
    /// Optional plaintext HTTP listener serving `GET /.well-known/acme-challenge/<token>`.
    pub http01_addr: Option<SocketAddr>,
    /// Server TLS certificate chain and key used on `enroll_addr` and `mtls_addr`.
    pub tls_identity: HubTlsIdentity,
    /// Optional separate server TLS identity for `mtls_addr` (defaults to `tls_identity`).
    pub mtls_tls_identity: Option<HubTlsIdentity>,
    /// Optional shared `rustls::crypto::CryptoProvider` override (defaults to
    /// [`nozdormu_proto::tls::cluster_mtls_provider`]).
    pub provider: Option<Arc<rustls::crypto::CryptoProvider>>,
}
