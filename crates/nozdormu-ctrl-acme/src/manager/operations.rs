use super::{
    AcmeError, AcmeManager, account::account_id, detect_cert_key_algorithm_from_pem,
    parse_key_algorithm,
};
use lers::{
    core::HttpTransport,
    storage::{CertMetadata, RenewalState},
};
use nozdormu_ctrl_store::{CertificateLifecycle, SecretAad, StoreError};
use nozdormu_proto::{CertId, CertSource, SiteConfig, TenantId};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use time::OffsetDateTime;
use url::Url;
use zilliax::{
    Bundle, Chain, Challenge, Error, Identity, Source, Trigger,
    hosted::{Intent, Managed},
    normalize_name, private_by_default,
};

#[doc = "Per-site automatic HTTPS preference."]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SiteHttps {
    #[doc = "Use tenant trust even for a publicly routable DNS name."]
    Private,
    #[doc = "Select trust by hostname when enabled."]
    #[serde(untagged)]
    Enabled(bool),
}

#[doc = "A tenant-authorized operation on one certificate binding."]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "kebab-case", deny_unknown_fields)]
pub enum CertificateAction {
    #[doc = "Enqueue at most one renewal for the given caller request."]
    Renew {
        #[doc = "Stable retry identity."]
        request_id: String,
    },
    #[doc = "Exclude a version immediately and request issuer revocation."]
    Revoke {
        #[doc = "SHA-256 of the leaf DER."]
        fingerprint: String,
    },
    #[doc = "Republish an eligible prior version."]
    Rollback,
    #[doc = "Supply a missing new-order receipt for the suspended operation."]
    Resolve {
        #[doc = "Original operation identifier."]
        operation: String,
        #[doc = "Issuer order URL."]
        order_url: String,
    },
    #[doc = "Accept custody of an ACME identity with verified provenance."]
    Adopt {
        #[doc = "Expected SHA-256 of the existing leaf DER."]
        fingerprint: String,
        #[doc = "Proof type for subsequent orders."]
        #[serde(default)]
        challenge: Challenge,
        #[doc = "Previously registered account algorithm."]
        #[serde(default)]
        account_key_algorithm: Option<String>,
    },
}

impl<T: HttpTransport + Clone + 'static> AcmeManager<T> {
    #[doc = "Compile accepted site hosts without initiating an order."]
    #[doc = "# Errors"]
    #[doc = "Rejects unauthorized names, missing DNS grants and conflicting identities."]
    pub async fn plan_site(
        &self,
        site: &mut SiteConfig,
        mode: Option<SiteHttps>,
        directory: &Url,
    ) -> Result<Vec<Intent>, AcmeError> {
        if mode == Some(SiteHttps::Enabled(false)) {
            return Ok(Vec::new());
        }
        let store = self.hub.store();
        let tenant = &site.tenant_id;
        let scope = store.get_tenant(tenant).await?;
        if mode.is_none() && scope.as_ref().is_none_or(|t| t.certificates.is_none()) {
            return Ok(Vec::new());
        }
        let policy = scope
            .filter(|t| t.enabled)
            .and_then(|t| t.certificates)
            .ok_or_else(|| AcmeError::Unauthorized(tenant.to_string()))?;
        let certs = store.list_certificates(Some(tenant)).await?;
        let existing = store.list_certificate_lifecycles(Some(tenant)).await?;
        let mut intents = BTreeMap::new();
        let algorithm = self
            .config
            .default_cert_key_algorithm
            .unwrap_or(self.config.key_algorithm)
            .try_into()?;
        for host in &mut site.hosts {
            if host == "*" {
                continue;
            }
            *host = normalize_name(host)?;
            if !policy.allows(host) {
                return Err(AcmeError::Unauthorized(host.clone()));
            }
            if certs.iter().any(|cert| {
                cert.delivery.is_none()
                    && cert.subjects.iter().any(|s| {
                        s == host
                            || s.strip_prefix("*.").is_some_and(|base| {
                                host.split_once('.').is_some_and(|(_, tail)| tail == base)
                            })
                    })
            }) {
                continue;
            }
            let identity = Identity {
                algorithm,
                ..Identity::server([&host])?
            };
            let source = if mode == Some(SiteHttps::Private) || private_by_default(host) {
                Source::Private
            } else {
                Source::Acme {
                    directory: directory.to_string(),
                }
            };
            let intent = if let Some(bound) = existing
                .iter()
                .filter(|r| !r.is_resolver())
                .map(|r| &r.state)
                .find(|r| {
                    !r.withdrawn
                        && r.intent.plan.identity.names.contains(host)
                        && r.intent.plan.identity.algorithm == algorithm
                        && (mode.is_none() || r.intent.plan.source == source)
                }) {
                self.authorize(tenant, &bound.intent.plan.identity).await?;
                let mut intent = bound.intent.clone();
                intent.plan.targets = store.certificate_targets(policy.targets.clone()).await?;
                intent
            } else {
                let challenge = match source {
                    Source::Private => Challenge::Auto,
                    _ if host.starts_with("*.") => Challenge::Dns01,
                    _ => Challenge::Http01,
                };
                self.intent(tenant, None, identity, source, challenge, None)
                    .await?
            };
            intents.insert(intent.plan.slot.name.clone(), intent);
        }
        site.hosts.sort();
        site.hosts.dedup();
        Ok(intents.into_values().collect())
    }

    #[doc = "Apply a conditional operation, then wake the durable owner."]
    #[doc = "# Errors"]
    #[doc = "Rejects mismatched ownership, stale operations or unsupported issuer state."]
    pub async fn operate(
        &self,
        tenant: &TenantId,
        id: &CertId,
        action: CertificateAction,
        directory: &Url,
    ) -> Result<CertificateLifecycle, AcmeError> {
        let store = self.hub.store();
        if let CertificateAction::Adopt {
            fingerprint,
            challenge,
            account_key_algorithm,
        } = action
        {
            let record = self
                .adopt(
                    tenant,
                    id,
                    &fingerprint,
                    challenge,
                    account_key_algorithm.as_deref(),
                    directory,
                )
                .await?;
            self.hub.notify_revision();
            self.wake();
            return Ok(record);
        }
        loop {
            let mut record = store
                .get_certificate_lifecycle(id)
                .await?
                .ok_or(Error::Missing("managed certificate"))?;
            if record.tenant() != *tenant {
                return Err(StoreError::Conflict.into());
            }
            let clock = OffsetDateTime::now_utc().unix_timestamp();
            if !matches!(action, CertificateAction::Revoke { .. }) {
                self.authorize(tenant, &record.state.intent.plan.identity)
                    .await?;
            }
            match &action {
                CertificateAction::Renew { request_id } => {
                    record.state.request(Trigger::Renew(request_id), clock)?;
                }
                CertificateAction::Rollback => record.state.rollback(clock)?,
                CertificateAction::Revoke { fingerprint } => {
                    record.state.revoke(fingerprint, clock)?;
                }
                CertificateAction::Resolve {
                    operation,
                    order_url,
                } => record.state.resolve(operation, order_url, clock)?,
                CertificateAction::Adopt { .. } => return Err(StoreError::Conflict.into()),
            }
            let version = record.version;
            match store.commit_certificate_lifecycle(record).await {
                Ok(saved) => {
                    self.hub.notify_revision();
                    self.wake();
                    return Ok(saved);
                }
                Err(StoreError::Conflict) if matches!(action, CertificateAction::Renew { .. }) => {
                    let current = store
                        .get_certificate_lifecycle(id)
                        .await?
                        .ok_or(StoreError::Conflict)?;
                    if current.version == version {
                        return Err(StoreError::Conflict.into());
                    }
                }
                Err(err) => return Err(err.into()),
            }
        }
    }

    async fn adopt(
        &self,
        tenant: &TenantId,
        id: &CertId,
        fingerprint: &str,
        mut challenge: Challenge,
        account: Option<&str>,
        directory: &Url,
    ) -> Result<CertificateLifecycle, AcmeError> {
        let store = self.hub.store();
        let prior = store
            .get_certificate(id)
            .await?
            .ok_or(Error::Missing("certificate"))?;
        if prior.source != CertSource::Acme
            || prior.tenant_id != *tenant
            || prior.delivery.is_some()
        {
            return Err(StoreError::Conflict.into());
        }
        let chain = Chain::from_pem(&prior.chain_pem)?;
        let meta = CertMetadata::from_leaf_der(&chain.der()?[0])?;
        let legacy = store
            .load_acme_cert(id.as_str())
            .await?
            .ok_or(Error::Missing("issuer record"))?;
        if chain.info()?.fingerprint != fingerprint
            || legacy.cert_name != id.as_str()
            || legacy.chain_pem != prior.chain_pem
            || serde_json::from_str::<CertMetadata>(&legacy.metadata_json)
                .map_err(StoreError::from)?
                != meta
        {
            return Err(StoreError::Conflict.into());
        }
        let account = account
            .map(parse_key_algorithm)
            .transpose()?
            .unwrap_or(self.config.default_account_key_algorithm);
        let aid = account_id(directory, account);
        let saved = store
            .load_acme_account(&aid)
            .await?
            .ok_or(Error::Missing("issuer account"))?;
        self.signer(&saved, directory, account)?;
        if saved.account_url.is_none()
            || !saved
                .contact_urls
                .iter()
                .eq(self.config.contact_urls.iter().map(Url::as_str))
        {
            return Err(StoreError::Conflict.into());
        }
        let mut identity = Identity::server(&prior.subjects)?;
        identity.algorithm = parse_key_algorithm(
            &detect_cert_key_algorithm_from_pem(&prior.chain_pem)
                .ok_or(Error::Invalid("unsupported leaf key"))?,
        )?
        .try_into()?;
        if challenge == Challenge::Auto {
            challenge = if identity.names.iter().any(|n| n.starts_with("*.")) {
                Challenge::Dns01
            } else {
                Challenge::Http01
            };
        }
        let intent = self
            .intent(
                tenant,
                Some(id.clone()),
                identity,
                Source::Acme {
                    directory: directory.to_string(),
                },
                challenge,
                Some(account),
            )
            .await?;
        let key = self.open_key(
            SecretAad::certificate_key(tenant.as_str(), id.as_str()),
            &prior.encrypted_key,
        )?;
        let original = self.hub.cipher().open_text(
            SecretAad::acme_cert(id.as_str()),
            &legacy.encrypted_private_key,
        )?;
        if key.as_str() != original.expose_secret() {
            return Err(StoreError::Conflict.into());
        }
        let bundle = Bundle::from_pem(chain, key)?;
        let renewal = store
            .load_acme_renewal_state(id.as_str())
            .await?
            .map(|json| serde_json::from_str::<RenewalState>(&json))
            .transpose()
            .map_err(StoreError::from)?
            .unwrap_or_default();
        let mut record = CertificateLifecycle::new(intent.clone());
        record.state = Managed::adopt_acme(
            intent,
            prior.encrypted_key.clone(),
            &bundle,
            &self.leaf_trust()?,
            &renewal,
            self.config.renewal_policy,
        )?;
        Ok(store.adopt_certificate(record, prior).await?)
    }
}
