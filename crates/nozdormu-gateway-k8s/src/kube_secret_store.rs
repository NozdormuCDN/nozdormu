//! `KubeSecretLersStore`: Kubernetes `Secret`-backed implementation of `lers::storage` traits
//! guarded by the `gateway.nozdormu.io/managed-by: lers` annotation so it NEVER overwrites
//! `cert-manager` or operator-managed TLS Secrets.

use std::collections::BTreeMap;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use lers::storage::{
    AccountId, AccountStore, CertName, CertStore, CertificateBundle, RenewalState,
    RenewalStateStore, StorageError, StoredAccount,
};
use nozdormu_k8s_client::{KubeClient, ObjectMeta};
use secrecy::{ExposeSecret as _, SecretString};
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use url::Url;

use crate::error::K8sGatewayError;
use crate::models::Secret;

/// Annotation key claiming exclusive ownership by embedded `lers`.
pub const MANAGED_BY_ANNOTATION: &str = "gateway.nozdormu.io/managed-by";
/// Required value for [`MANAGED_BY_ANNOTATION`] on any Secret written by [`KubeSecretLersStore`].
pub const MANAGED_BY_LERS: &str = "lers";

const ACCOUNT_PREFIX: &str = "nozdormu-lers-account-";
const CERT_PREFIX: &str = "nozdormu-lers-cert-";
const STATE_PREFIX: &str = "nozdormu-lers-state-";

/// Cloneable Kubernetes `Secret` store implementing `lers::storage` contracts.
#[derive(Clone, Debug)]
pub struct KubeSecretLersStore {
    client: KubeClient,
    namespace: String,
}

impl KubeSecretLersStore {
    /// Creates a new [`KubeSecretLersStore`] storing Secrets in `namespace`.
    #[must_use]
    pub fn new(client: KubeClient, namespace: impl Into<String>) -> Self {
        Self {
            client,
            namespace: namespace.into(),
        }
    }

    fn collection_path(&self) -> String {
        format!("/api/v1/namespaces/{}/secrets", self.namespace)
    }

    fn item_path(&self, name: &str) -> String {
        format!("{}/{name}", self.collection_path())
    }

    async fn upsert_owned_secret(&self, mut secret: Secret) -> Result<(), StorageError> {
        let name = secret.metadata.name.clone();
        let path = self.item_path(&name);
        secret
            .metadata
            .annotations
            .insert(MANAGED_BY_ANNOTATION.to_owned(), MANAGED_BY_LERS.to_owned());

        match self.client.get_json::<Secret>(&path).await {
            Ok(existing) => {
                let owner = existing
                    .metadata
                    .annotations
                    .get(MANAGED_BY_ANNOTATION)
                    .map(String::as_str);
                if owner != Some(MANAGED_BY_LERS) {
                    let err = K8sGatewayError::UnmanagedSecret {
                        namespace: self.namespace.clone(),
                        name,
                        annotation: MANAGED_BY_ANNOTATION,
                    };
                    return Err(StorageError::Io {
                        path: path.into(),
                        source: std::io::Error::new(
                            std::io::ErrorKind::PermissionDenied,
                            format!("save_secret: {err}"),
                        ),
                    });
                }
                secret.metadata.resource_version = existing.metadata.resource_version;
                self.client
                    .replace_json::<_, Secret>(&path, &secret)
                    .await
                    .map_err(|err| io_err("replace_secret", &path, err))?;
                Ok(())
            }
            Err(err) if err.is_not_found() => {
                self.client
                    .create_json::<_, Secret>(&self.collection_path(), &secret)
                    .await
                    .map_err(|err| io_err("create_secret", &path, err))?;
                Ok(())
            }
            Err(err) => Err(io_err("get_secret", &path, err)),
        }
    }
}

#[derive(Serialize, Deserialize)]
struct AccountJson {
    directory: String,
    account_url: String,
    contact: Vec<String>,
    private_key_pem: String,
    pending_private_key_pem: Option<String>,
    created_at_unix: i64,
}

impl AccountStore for KubeSecretLersStore {
    async fn load_account(&self, id: &AccountId) -> Result<Option<StoredAccount>, StorageError> {
        let name = format!("{ACCOUNT_PREFIX}{}", sanitize_k8s_name(id.as_str()));
        let path = self.item_path(&name);
        let secret = match self.client.get_json::<Secret>(&path).await {
            Ok(s) => s,
            Err(err) if err.is_not_found() => return Ok(None),
            Err(err) => return Err(io_err("load_account", &path, err)),
        };
        let Some(b64) = secret.data.get("account.json") else {
            return Ok(None);
        };
        let raw = BASE64_STANDARD
            .decode(b64.trim())
            .map_err(|err| invalid_data("load_account", &path, err))?;
        let dto: AccountJson =
            serde_json::from_slice(&raw).map_err(|err| invalid_data("load_account", &path, err))?;
        let directory =
            Url::parse(&dto.directory).map_err(|err| invalid_data("load_account", &path, err))?;
        let account_url =
            Url::parse(&dto.account_url).map_err(|err| invalid_data("load_account", &path, err))?;
        let mut contact = Vec::with_capacity(dto.contact.len());
        for c in dto.contact {
            contact.push(Url::parse(&c).map_err(|err| invalid_data("load_account", &path, err))?);
        }
        let created_at = OffsetDateTime::from_unix_timestamp(dto.created_at_unix)
            .unwrap_or_else(|_| OffsetDateTime::now_utc());
        Ok(Some(StoredAccount {
            directory,
            account_url,
            contact,
            private_key_pem: SecretString::from(dto.private_key_pem),
            pending_private_key_pem: dto.pending_private_key_pem.map(SecretString::from),
            created_at,
        }))
    }

    async fn save_account(
        &self,
        id: &AccountId,
        account: &StoredAccount,
    ) -> Result<(), StorageError> {
        let name = format!("{ACCOUNT_PREFIX}{}", sanitize_k8s_name(id.as_str()));
        let path = self.item_path(&name);
        let dto = AccountJson {
            directory: account.directory.to_string(),
            account_url: account.account_url.to_string(),
            contact: account.contact.iter().map(ToString::to_string).collect(),
            private_key_pem: account.private_key_pem.expose_secret().to_owned(),
            pending_private_key_pem: account
                .pending_private_key_pem
                .as_ref()
                .map(|s| s.expose_secret().to_owned()),
            created_at_unix: account.created_at.unix_timestamp(),
        };
        let bytes =
            serde_json::to_vec(&dto).map_err(|err| invalid_data("save_account", &path, err))?;
        let mut data = BTreeMap::new();
        data.insert("account.json".to_owned(), BASE64_STANDARD.encode(bytes));
        let secret = Secret {
            api_version: Some("v1".to_owned()),
            kind: Some("Secret".to_owned()),
            metadata: ObjectMeta {
                name,
                namespace: Some(self.namespace.clone()),
                ..Default::default()
            },
            secret_type: Some("Opaque".to_owned()),
            data,
        };
        self.upsert_owned_secret(secret).await
    }
}

impl CertStore for KubeSecretLersStore {
    async fn load_certificate(
        &self,
        cert_name: &CertName,
    ) -> Result<Option<CertificateBundle>, StorageError> {
        let name = format!("{CERT_PREFIX}{}", sanitize_k8s_name(cert_name.as_str()));
        let path = self.item_path(&name);
        let secret = match self.client.get_json::<Secret>(&path).await {
            Ok(s) => s,
            Err(err) if err.is_not_found() => return Ok(None),
            Err(err) => return Err(io_err("load_certificate", &path, err)),
        };
        let (Some(crt_b64), Some(key_b64)) =
            (secret.data.get("tls.crt"), secret.data.get("tls.key"))
        else {
            return Ok(None);
        };
        let crt = String::from_utf8(
            BASE64_STANDARD
                .decode(crt_b64.trim())
                .map_err(|err| invalid_data("load_certificate", &path, err))?,
        )
        .map_err(|err| invalid_data("load_certificate", &path, err))?;
        let key = String::from_utf8(
            BASE64_STANDARD
                .decode(key_b64.trim())
                .map_err(|err| invalid_data("load_certificate", &path, err))?,
        )
        .map_err(|err| invalid_data("load_certificate", &path, err))?;
        let bundle = CertificateBundle::try_new(cert_name.clone(), crt, SecretString::from(key))?;
        Ok(Some(bundle))
    }

    async fn save_certificate(&self, bundle: &CertificateBundle) -> Result<(), StorageError> {
        let name = format!("{CERT_PREFIX}{}", sanitize_k8s_name(bundle.name().as_str()));
        let mut data = BTreeMap::new();
        data.insert(
            "tls.crt".to_owned(),
            BASE64_STANDARD.encode(bundle.chain_pem().as_bytes()),
        );
        data.insert(
            "tls.key".to_owned(),
            BASE64_STANDARD.encode(bundle.private_key_pem().expose_secret().as_bytes()),
        );
        let mut annotations = BTreeMap::new();
        annotations.insert(
            "gateway.nozdormu.io/cert-name".to_owned(),
            bundle.name().as_str().to_owned(),
        );
        let secret = Secret {
            api_version: Some("v1".to_owned()),
            kind: Some("Secret".to_owned()),
            metadata: ObjectMeta {
                name,
                namespace: Some(self.namespace.clone()),
                annotations,
                ..Default::default()
            },
            secret_type: Some("kubernetes.io/tls".to_owned()),
            data,
        };
        self.upsert_owned_secret(secret).await
    }

    async fn list_certificates(&self) -> Result<Vec<CertName>, StorageError> {
        let path = self.collection_path();
        let list = self
            .client
            .list::<Secret>(&path)
            .await
            .map_err(|err| io_err("list_certificates", &path, err))?;
        let mut names = Vec::new();
        for s in list.items {
            if s.metadata
                .annotations
                .get(MANAGED_BY_ANNOTATION)
                .map(String::as_str)
                != Some(MANAGED_BY_LERS)
            {
                continue;
            }
            if let Some(raw_name) = s.metadata.annotations.get("gateway.nozdormu.io/cert-name")
                && let Ok(cn) = CertName::try_new(raw_name)
            {
                names.push(cn);
            }
        }
        names.sort();
        Ok(names)
    }
}

impl RenewalStateStore for KubeSecretLersStore {
    async fn load_renewal_state(
        &self,
        cert_name: &CertName,
    ) -> Result<Option<RenewalState>, StorageError> {
        let name = format!("{STATE_PREFIX}{}", sanitize_k8s_name(cert_name.as_str()));
        let path = self.item_path(&name);
        let secret = match self.client.get_json::<Secret>(&path).await {
            Ok(s) => s,
            Err(err) if err.is_not_found() => return Ok(None),
            Err(err) => return Err(io_err("load_renewal_state", &path, err)),
        };
        let Some(b64) = secret.data.get("renewal.json") else {
            return Ok(None);
        };
        let bytes = BASE64_STANDARD
            .decode(b64.trim())
            .map_err(|err| invalid_data("load_renewal_state", &path, err))?;
        let state = serde_json::from_slice(&bytes)
            .map_err(|err| invalid_data("load_renewal_state", &path, err))?;
        Ok(Some(state))
    }

    async fn save_renewal_state(
        &self,
        cert_name: &CertName,
        state: &RenewalState,
    ) -> Result<(), StorageError> {
        let name = format!("{STATE_PREFIX}{}", sanitize_k8s_name(cert_name.as_str()));
        let path = self.item_path(&name);
        let bytes = serde_json::to_vec(state)
            .map_err(|err| invalid_data("save_renewal_state", &path, err))?;
        let mut data = BTreeMap::new();
        data.insert("renewal.json".to_owned(), BASE64_STANDARD.encode(bytes));
        let secret = Secret {
            api_version: Some("v1".to_owned()),
            kind: Some("Secret".to_owned()),
            metadata: ObjectMeta {
                name,
                namespace: Some(self.namespace.clone()),
                ..Default::default()
            },
            secret_type: Some("Opaque".to_owned()),
            data,
        };
        self.upsert_owned_secret(secret).await
    }
}

fn sanitize_k8s_name(raw: &str) -> String {
    raw.chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '.' {
                c.to_ascii_lowercase()
            } else {
                '-'
            }
        })
        .collect()
}

fn io_err(operation: &'static str, path: &str, err: impl std::fmt::Display) -> StorageError {
    StorageError::Io {
        path: path.into(),
        source: std::io::Error::other(format!("{operation}: {err}")),
    }
}

fn invalid_data(operation: &'static str, path: &str, err: impl std::fmt::Display) -> StorageError {
    StorageError::Io {
        path: path.into(),
        source: std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("{operation}: {err}"),
        ),
    }
}
