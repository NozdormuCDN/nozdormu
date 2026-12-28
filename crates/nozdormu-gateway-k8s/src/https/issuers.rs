use std::fs;

use lers::core::{IssueOptions, NewAccountOptions, TermsOfService, TransportOptions, TrustAnchors};
use lers::crypto::{AcmeSigner, KeyAlgorithm, PrivateKeyMaterial};
use lers::http::ReqwestTransport;
use nozdormu_proto::SecretText;
use rustls_pki_types::{CertificateDer, pem::PemObject as _};
use secrecy::SecretString;
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use url::Url;
use zilliax::{Algorithm, Authority, Error, Issuer, Result, Trust, hosted::acme};

use super::controller::Writer;
use super::secrets::{Key, host_error};

#[derive(Deserialize, Serialize)]
pub(super) struct Delegation {
    root: String,
    issuer: String,
    key: SecretText,
}

impl Delegation {
    pub(super) fn generate(name: &str, algorithm: Algorithm, now: OffsetDateTime) -> Result<Self> {
        let authority = Authority::generate(name, algorithm, now)?;
        Ok(Self {
            root: authority.root_pem().into(),
            issuer: authority.issuer.certificate_pem().into(),
            key: SecretText::new(authority.issuer.key_pem().to_string()),
        })
    }

    pub(super) fn issuer(&self, now: OffsetDateTime) -> Result<Issuer> {
        Issuer::load_pem(&self.root, &self.issuer, self.key.expose_secret(), now)
    }
}

#[derive(Deserialize, Serialize)]
struct Account {
    directory: Url,
    receipt: Option<Url>,
    key: SecretText,
    contacts: Vec<Url>,
}

impl Writer<'_> {
    pub(super) async fn private_issuer(&self, create: bool) -> Result<Issuer> {
        let ctrl = self.controller;
        let tenant = &self.binding.intent.plan.slot.tenant;
        let key = Key::identity(&ctrl.policy, &ctrl.election.namespace, tenant, false);
        let now = OffsetDateTime::now_utc();
        let saved = match key.read(&ctrl.client).await? {
            Some(saved) => saved,
            None if create => {
                let record = Delegation::generate(tenant, Algorithm::P256, now)?;
                self.check().await?;
                key.put(&ctrl.client, None, key.encode(&record)?).await?
            }
            None => return Err(Error::Missing("private Gateway authority")),
        };
        key.decode::<Delegation>(&saved)?.issuer(now)
    }

    pub(super) async fn public_issuer(
        &self,
        options: IssueOptions,
        create: bool,
    ) -> Result<(acme::Issuer<ReqwestTransport>, Trust)> {
        let ctrl = self.controller;
        let cfg = &ctrl.policy.acme;
        let tenant = &self.binding.intent.plan.slot.tenant;
        let key = Key::identity(&ctrl.policy, &ctrl.election.namespace, tenant, true);
        let roots = Trust::from_path(cfg.certificate_root.as_deref())?;
        let mut transport = TransportOptions::default();
        if let Some(path) = &cfg.directory_root {
            let pem = fs::read(path)?;
            let certificates =
                CertificateDer::pem_slice_iter(&pem).collect::<std::result::Result<Vec<_>, _>>()?;
            transport.trust_anchors = TrustAnchors::Only(certificates);
        }
        let transport = ReqwestTransport::new(&transport).map_err(host_error)?;
        let directory = Url::parse(&cfg.directory).map_err(host_error)?;
        let saved = match key.read(&ctrl.client).await? {
            Some(saved) => saved,
            None if create => {
                let record = Account {
                    directory: directory.clone(),
                    receipt: None,
                    key: SecretText::new(Algorithm::P256.private_key_pem()?.to_string()),
                    contacts: cfg
                        .contacts
                        .iter()
                        .map(|contact| Url::parse(contact).map_err(host_error))
                        .collect::<Result<_>>()?,
                };
                self.check().await?;
                key.put(&ctrl.client, None, key.encode(&record)?).await?
            }
            None => return Err(Error::Missing("ACME account")),
        };
        let mut record: Account = key.decode(&saved)?;
        if record.directory != directory {
            return Err(Error::Conflict);
        }
        let material = PrivateKeyMaterial::from_pkcs8_pem(&SecretString::from(
            record.key.expose_secret().to_owned(),
        ))
        .map_err(host_error)?;
        let signer = AcmeSigner::new(material).map_err(host_error)?;
        if signer.algorithm() != KeyAlgorithm::EcP256 {
            return Err(Error::Conflict);
        }
        let account = NewAccountOptions {
            contact: record.contacts.clone(),
            terms_of_service: TermsOfService::Agreed,
            external_account: None,
        };
        self.check().await?;
        let client = acme::bind_account(
            transport,
            &directory,
            lers::core::RetryPolicy::default(),
            signer,
            record.receipt.clone(),
            &account,
        )
        .await?;
        if record.receipt.is_none() {
            record.receipt = Some(client.account_url().clone());
            self.check().await?;
            key.put(&ctrl.client, Some(&saved), key.encode(&record)?)
                .await?;
        }
        Ok((
            acme::Issuer::new(client, options, lers::core::RenewalPolicy::default()),
            roots,
        ))
    }
}
