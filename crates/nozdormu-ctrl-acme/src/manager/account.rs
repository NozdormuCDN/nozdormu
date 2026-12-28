use lers::core::{AccountBound, AcmeClient, HttpTransport, NewAccountOptions};
use lers::crypto::{AcmeSigner, KeyAlgorithm, PrivateKeyMaterial};
use nozdormu_ctrl_store::{SecretAad, StoreError, StoredAcmeAccountRecord, sha256_hex};
use secrecy::{ExposeSecret, SecretString};
use time::{OffsetDateTime, format_description::well_known::Rfc3339};
use url::Url;

use super::{AcmeError, AcmeManager};

pub(super) fn account_id(directory: &Url, algorithm: KeyAlgorithm) -> String {
    let digest = if algorithm == KeyAlgorithm::EcP256 {
        sha256_hex(directory.as_str().as_bytes())
    } else {
        sha256_hex(format!("{directory}#{}", algorithm.name()).as_bytes())
    };
    format!("acct_{}", &digest[..24])
}

impl<T: HttpTransport + Clone + 'static> AcmeManager<T> {
    pub(super) fn signer(
        &self,
        account: &StoredAcmeAccountRecord,
        directory: &Url,
        algorithm: KeyAlgorithm,
    ) -> Result<AcmeSigner, AcmeError> {
        let id = account_id(directory, algorithm);
        if account.account_id != id
            || account.account_url.as_ref().is_some_and(|url| {
                Url::parse(url).ok().is_none_or(|url| {
                    url.origin() != directory.origin()
                        || !url.username().is_empty()
                        || url.password().is_some()
                        || url.fragment().is_some()
                })
            })
        {
            return Err(StoreError::Conflict.into());
        }
        if account.directory_url != directory.as_str()
            || account.encrypted_pending_private_key.is_some()
        {
            return Err(StoreError::Conflict.into());
        }
        let key = self
            .hub
            .cipher()
            .open_text(SecretAad::acme_account(&id), &account.encrypted_private_key)?;
        let signer = AcmeSigner::new(PrivateKeyMaterial::from_pkcs8_pem(&SecretString::from(
            key.expose_secret().to_owned(),
        ))?)?;
        if signer.algorithm() != algorithm {
            return Err(StoreError::Conflict.into());
        }
        Ok(signer)
    }

    pub(super) async fn client(
        &self,
        directory: &Url,
        algorithm: KeyAlgorithm,
    ) -> Result<AcmeClient<AccountBound, T>, AcmeError> {
        let cache_key = (directory.to_string(), algorithm);
        if let Some(stored) = self.clients.read().await.get(&cache_key) {
            return Ok(stored.clone());
        }
        let id = account_id(directory, algorithm);
        let store = self.hub.store();
        let mut account = if let Some(account) = store.load_acme_account(&id).await? {
            account
        } else {
            let signer = AcmeSigner::generate(algorithm)?;
            let key = signer.private_key().to_pkcs8_pem();
            let record = StoredAcmeAccountRecord {
                account_id: id.clone(),
                directory_url: directory.to_string(),
                account_url: None,
                contact_urls: self
                    .config
                    .contact_urls
                    .iter()
                    .map(ToString::to_string)
                    .collect(),
                encrypted_private_key: self
                    .hub
                    .cipher()
                    .seal(SecretAad::acme_account(&id), key.expose_secret().as_bytes())?,
                encrypted_pending_private_key: None,
                created_at_rfc3339: OffsetDateTime::now_utc()
                    .format(&Rfc3339)
                    .map_err(|e| AcmeError::InvalidInput(e.to_string()))?,
            };
            match store.save_acme_account(record.clone()).await {
                Ok(()) => record,
                Err(StoreError::Conflict) => store
                    .load_acme_account(&id)
                    .await?
                    .ok_or(StoreError::Conflict)?,
                Err(e) => return Err(e.into()),
            }
        };
        let signer = self.signer(&account, directory, algorithm)?;
        let unbound =
            AcmeClient::connect(self.transport.clone(), directory, self.config.retry_policy)
                .await?;
        let client = if let Some(url) = account.account_url {
            let receipt = Url::parse(&url).map_err(|e| AcmeError::InvalidInput(e.to_string()))?;
            unbound.restore_account(signer, receipt).await?
        } else {
            let options = NewAccountOptions {
                contact: account
                    .contact_urls
                    .iter()
                    .map(|u| Url::parse(u))
                    .collect::<Result<_, _>>()
                    .map_err(|e| AcmeError::InvalidInput(e.to_string()))?,
                terms_of_service: self.config.terms_of_service,
                external_account: None,
            };
            let client = unbound.register_account(signer, &options).await?;
            account.account_url = Some(client.account_url().to_string());
            store.save_acme_account(account).await?;
            client
        };
        self.clients.write().await.insert(cache_key, client.clone());
        Ok(client)
    }
}
