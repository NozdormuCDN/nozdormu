//! `lers-storage` trait adapters backed by any [`CtrlStore`] and [`EnvelopeCipher`].
//!
//! Enables `nozdormu-ctrl-acme` to run `lers::core::AcmeClient`, `Issuer`, and `Renewer`
//! directly against `RedbCtrlStore` or `PgCtrlStore` with AEAD-sealed private keys.

use std::path::PathBuf;
use std::sync::Arc;

use lers::storage::{
    AccountId, AccountStore, CertName, CertStore, CertificateBundle, RenewalState,
    RenewalStateStore, StorageError, StoredAccount,
};
use nozdormu_proto::SecretText;
use secrecy::{ExposeSecret, SecretString};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;
use url::Url;

use crate::cipher::{EnvelopeCipher, SecretAad};
use crate::error::StoreError;
use crate::store::CtrlStore;
use crate::types::{StoredAcmeAccountRecord, StoredAcmeCertRecord};

/// Adapter exposing `lers::storage::{AccountStore, CertStore, RenewalStateStore}` over a
/// control-plane [`CtrlStore`] and [`EnvelopeCipher`].
#[derive(Clone)]
pub struct CtrlLersStore {
    store: Arc<dyn CtrlStore>,
    cipher: Arc<EnvelopeCipher>,
}

impl std::fmt::Debug for CtrlLersStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CtrlLersStore")
            .field("cipher", &self.cipher)
            .finish_non_exhaustive()
    }
}

impl CtrlLersStore {
    /// Creates a new `lers-storage` adapter backed by `store` and encrypting private keys with
    /// `cipher`.
    #[must_use]
    pub fn new(store: Arc<dyn CtrlStore>, cipher: Arc<EnvelopeCipher>) -> Self {
        Self { store, cipher }
    }

    /// Returns a reference to the underlying [`CtrlStore`].
    #[must_use]
    pub fn store(&self) -> &Arc<dyn CtrlStore> {
        &self.store
    }

    /// Returns a reference to the underlying [`EnvelopeCipher`].
    #[must_use]
    pub fn cipher(&self) -> &Arc<EnvelopeCipher> {
        &self.cipher
    }
}

fn map_store_err(context: &str, err: &StoreError) -> StorageError {
    StorageError::Corrupted {
        path: PathBuf::from(format!("ctrl-store://{context}")),
        reason: err.to_string(),
    }
}

impl AccountStore for CtrlLersStore {
    async fn load_account(&self, id: &AccountId) -> Result<Option<StoredAccount>, StorageError> {
        let Some(rec) = self
            .store
            .load_acme_account(id.as_str())
            .await
            .map_err(|e| map_store_err("acme_accounts", &e))?
        else {
            return Ok(None);
        };

        let directory = Url::parse(&rec.directory_url).map_err(|e| StorageError::Corrupted {
            path: PathBuf::from("ctrl-store://acme_accounts"),
            reason: format!("invalid directory URL: {e}"),
        })?;
        let account_url = Url::parse(&rec.account_url).map_err(|e| StorageError::Corrupted {
            path: PathBuf::from("ctrl-store://acme_accounts"),
            reason: format!("invalid account URL: {e}"),
        })?;
        let mut contact = Vec::with_capacity(rec.contact_urls.len());
        for raw in &rec.contact_urls {
            contact.push(Url::parse(raw).map_err(|e| StorageError::Corrupted {
                path: PathBuf::from("ctrl-store://acme_accounts"),
                reason: format!("invalid contact URL: {e}"),
            })?);
        }

        let key_text = self
            .cipher
            .open_text(
                SecretAad::acme_account(id.as_str()),
                &rec.encrypted_private_key,
            )
            .map_err(|e| map_store_err("acme_accounts/key", &e))?;
        let pending_key = match &rec.encrypted_pending_private_key {
            Some(blob) => {
                let pending = self
                    .cipher
                    .open_text(SecretAad::acme_account_pending(id.as_str()), blob)
                    .map_err(|e| map_store_err("acme_accounts/pending_key", &e))?;
                Some(SecretString::from(pending.expose_secret().to_owned()))
            }
            None => None,
        };

        let created_at = OffsetDateTime::parse(&rec.created_at_rfc3339, &Rfc3339).map_err(|e| {
            StorageError::Corrupted {
                path: PathBuf::from("ctrl-store://acme_accounts"),
                reason: format!("invalid RFC3339 timestamp: {e}"),
            }
        })?;

        Ok(Some(StoredAccount {
            directory,
            account_url,
            contact,
            private_key_pem: SecretString::from(key_text.expose_secret().to_owned()),
            pending_private_key_pem: pending_key,
            created_at,
        }))
    }

    async fn save_account(
        &self,
        id: &AccountId,
        account: &StoredAccount,
    ) -> Result<(), StorageError> {
        let encrypted_private_key = self
            .cipher
            .seal_text(
                SecretAad::acme_account(id.as_str()),
                &SecretText::new(account.private_key_pem.expose_secret()),
            )
            .map_err(|e| map_store_err("acme_accounts/key", &e))?;

        let encrypted_pending_private_key = match &account.pending_private_key_pem {
            Some(pending) => Some(
                self.cipher
                    .seal_text(
                        SecretAad::acme_account_pending(id.as_str()),
                        &SecretText::new(pending.expose_secret()),
                    )
                    .map_err(|e| map_store_err("acme_accounts/pending_key", &e))?,
            ),
            None => None,
        };

        let created_at_rfc3339 =
            account
                .created_at
                .format(&Rfc3339)
                .map_err(|e| StorageError::Corrupted {
                    path: PathBuf::from("ctrl-store://acme_accounts"),
                    reason: format!("failed to format created_at: {e}"),
                })?;

        let record = StoredAcmeAccountRecord {
            account_id: id.as_str().to_owned(),
            directory_url: account.directory.to_string(),
            account_url: account.account_url.to_string(),
            contact_urls: account.contact.iter().map(Url::to_string).collect(),
            encrypted_private_key,
            encrypted_pending_private_key,
            created_at_rfc3339,
        };

        self.store
            .save_acme_account(record)
            .await
            .map_err(|e| map_store_err("acme_accounts", &e))
    }
}

impl CertStore for CtrlLersStore {
    async fn load_certificate(
        &self,
        name: &CertName,
    ) -> Result<Option<CertificateBundle>, StorageError> {
        let Some(rec) = self
            .store
            .load_acme_cert(name.as_str())
            .await
            .map_err(|e| map_store_err("acme_certs", &e))?
        else {
            return Ok(None);
        };

        let key_text = self
            .cipher
            .open_text(
                SecretAad::acme_cert(name.as_str()),
                &rec.encrypted_private_key,
            )
            .map_err(|e| map_store_err("acme_certs/key", &e))?;
        let bundle = CertificateBundle::try_new(
            name.clone(),
            rec.chain_pem,
            SecretString::from(key_text.expose_secret().to_owned()),
        )?;
        Ok(Some(bundle))
    }

    async fn save_certificate(&self, bundle: &CertificateBundle) -> Result<(), StorageError> {
        let encrypted_private_key = self
            .cipher
            .seal_text(
                SecretAad::acme_cert(bundle.name().as_str()),
                &SecretText::new(bundle.private_key_pem().expose_secret()),
            )
            .map_err(|e| map_store_err("acme_certs/key", &e))?;
        let metadata_json =
            serde_json::to_string(bundle.metadata()).map_err(StorageError::Encode)?;
        let record = StoredAcmeCertRecord {
            cert_name: bundle.name().as_str().to_owned(),
            chain_pem: bundle.chain_pem().to_owned(),
            encrypted_private_key,
            metadata_json,
        };
        self.store
            .save_acme_cert(record)
            .await
            .map_err(|e| map_store_err("acme_certs", &e))
    }

    async fn list_certificates(&self) -> Result<Vec<CertName>, StorageError> {
        let names = self
            .store
            .list_acme_certs()
            .await
            .map_err(|e| map_store_err("acme_certs", &e))?;
        let mut out = Vec::with_capacity(names.len());
        for raw in names {
            out.push(CertName::try_new(&raw)?);
        }
        Ok(out)
    }
}

impl RenewalStateStore for CtrlLersStore {
    async fn load_renewal_state(
        &self,
        name: &CertName,
    ) -> Result<Option<RenewalState>, StorageError> {
        let Some(raw) = self
            .store
            .load_acme_renewal_state(name.as_str())
            .await
            .map_err(|e| map_store_err("acme_renewal_state", &e))?
        else {
            return Ok(None);
        };
        let state =
            serde_json::from_str::<RenewalState>(&raw).map_err(|e| StorageError::Corrupted {
                path: PathBuf::from("ctrl-store://acme_renewal_state"),
                reason: format!("invalid renewal state JSON: {e}"),
            })?;
        Ok(Some(state))
    }

    async fn save_renewal_state(
        &self,
        name: &CertName,
        state: &RenewalState,
    ) -> Result<(), StorageError> {
        let json = serde_json::to_string(state).map_err(StorageError::Encode)?;
        self.store
            .save_acme_renewal_state(name.as_str(), &json)
            .await
            .map_err(|e| map_store_err("acme_renewal_state", &e))
    }
}
