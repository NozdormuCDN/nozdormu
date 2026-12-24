//! Errors returned by `nozdormu-gateway-k8s`.

use thiserror::Error;

/// Error produced by Gateway API translation, `KubeSecretLersStore`, or the embedded K8s provider.
#[derive(Debug, Error)]
pub enum K8sGatewayError {
    /// Underlying Kubernetes client error.
    #[error("kubernetes client error: {0}")]
    Client(#[from] nozdormu_k8s_client::KubeError),

    /// Invalid configuration or Secret data.
    #[error("invalid kubernetes gateway config: {0}")]
    Config(String),

    /// Attempted to write a TLS Secret owned by an external controller (e.g. `cert-manager`).
    #[error("refusing to overwrite Secret `{namespace}/{name}` without `{annotation}: lers`")]
    UnmanagedSecret {
        /// Secret namespace.
        namespace: String,
        /// Secret name.
        name: String,
        /// Required ownership annotation key.
        annotation: &'static str,
    },
}
