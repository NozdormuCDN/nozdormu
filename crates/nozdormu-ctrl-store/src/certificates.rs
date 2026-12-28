use std::collections::{BTreeMap, BTreeSet};

use nozdormu_proto::{
    CertId, CertSource, CertificateBundleDto, CertificateDelivery, Revision, SealedBlob,
    SiteConfig, SiteId, TenantId,
};
use serde::{Deserialize, Serialize};
use zilliax::{
    Source,
    hosted::{Intent, Managed},
};

use crate::{StoreError, types::CtrlDeltaOp};

#[doc = "A sealed Zilliax record and its durable projection cursor."]
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CertificateLifecycle {
    #[doc = "Optimistic concurrency token for all transitions."]
    pub version: u64,
    #[doc = "Last committed deployment or removal in the Edge changelog."]
    pub revision: Revision,
    #[doc = "Sites referring to this automatic binding."]
    pub owners: BTreeSet<SiteId>,
    #[doc = "The issuer state, with envelope-encrypted private keys."]
    pub state: Managed<SealedBlob>,
}

impl CertificateLifecycle {
    #[doc = "Create an uncommitted certificate binding."]
    #[must_use]
    pub fn new(intent: Intent) -> Self {
        Self {
            version: 0,
            revision: Revision::ZERO,
            owners: BTreeSet::new(),
            state: Managed::new(intent),
        }
    }

    #[doc = "Return the persisted certificate identifier."]
    #[must_use]
    pub fn id(&self) -> CertId {
        CertId::from(self.state.intent.plan.slot.name.as_str())
    }

    #[doc = "Return the immutable tenant identity."]
    #[must_use]
    pub fn tenant(&self) -> TenantId {
        TenantId::from(self.state.intent.plan.slot.tenant.as_str())
    }

    #[doc = "Derive the encrypted WatchHub projection from the serving generation."]
    #[must_use]
    pub fn projection(&self) -> Option<CertificateBundleDto> {
        let serving = self.state.serving()?;
        let plan = &self.state.intent.plan;
        Some(CertificateBundleDto {
            id: self.id(),
            tenant_id: self.tenant(),
            subjects: plan.identity.names.iter().cloned().collect(),
            chain_pem: serving.chain_pem.clone(),
            encrypted_key: serving.key.clone(),
            not_after_unix: serving.version.info.not_after,
            source: match plan.source {
                Source::Acme { .. } => CertSource::Acme,
                Source::External { .. } => CertSource::Custom,
                Source::Private | Source::Csr { .. } => CertSource::Private,
            },
            delivery: Some(CertificateDelivery {
                operation: serving.version.operation.clone(),
                deployment: self.state.deployment,
                targets: plan.targets.clone(),
            }),
        })
    }
}

pub(crate) enum Change {
    Save(Box<CertificateLifecycle>),
    Site(SiteId, Option<Box<Intent>>),
    External(Option<Box<CertificateBundleDto>>),
}

pub(crate) struct Publication {
    pub record: Option<CertificateLifecycle>,
    pub event: Option<CtrlDeltaOp>,
}

impl Change {
    pub(crate) fn prepare(
        self,
        id: &CertId,
        old: Option<&CertificateLifecycle>,
        current: Option<CertificateBundleDto>,
    ) -> Result<Publication, StoreError> {
        let mut record = match self {
            Self::External(value) => {
                if old.is_some()
                    || value.as_ref().is_some_and(|cert| {
                        cert.delivery.is_some()
                            || current
                                .as_ref()
                                .is_some_and(|prior| prior.tenant_id != cert.tenant_id)
                    })
                {
                    return Err(StoreError::Conflict);
                }
                let event = match value {
                    Some(cert) => Some(CtrlDeltaOp::UpsertCert(cert)),
                    None => current.map(|_| CtrlDeltaOp::DeleteCert(id.clone())),
                };
                return Ok(Publication {
                    record: None,
                    event,
                });
            }
            Self::Save(record) => {
                if record.version != old.map_or(0, |r| r.version)
                    || old.is_some_and(|r| {
                        r.state.intent.plan.slot != record.state.intent.plan.slot
                            || r.owners != record.owners
                            || record.state.epoch < r.state.epoch
                            || record.state.generation < r.state.generation
                            || record.state.deployment < r.state.deployment
                    })
                    || (old.is_none() && !record.owners.is_empty())
                {
                    return Err(StoreError::Conflict);
                }
                *record
            }
            Self::Site(site, Some(intent)) => {
                let mut record = if let Some(mut record) = old.cloned() {
                    if !record.state.intent.same_issuance(&intent)
                        && record.owners.iter().any(|owner| *owner != site)
                    {
                        return Err(StoreError::Conflict);
                    }
                    record
                        .state
                        .reconcile(*intent)
                        .map_err(|_| StoreError::Conflict)?;
                    record
                } else {
                    CertificateLifecycle::new(*intent)
                };
                record.owners.insert(site);
                record
            }
            Self::Site(site, None) => {
                let mut record = old.cloned().ok_or(StoreError::Conflict)?;
                if !record.owners.remove(&site) {
                    return Err(StoreError::Conflict);
                }
                if record.owners.is_empty() {
                    record.state.withdraw();
                }
                record
            }
        };
        record
            .state
            .intent
            .validate()
            .map_err(|err| StoreError::InvalidInput(err.to_string()))?;
        if record.id() != *id || (current.is_some() && old.is_none()) {
            return Err(StoreError::Conflict);
        }
        record.revision = old.map_or(Revision::ZERO, |r| r.revision);
        if old != Some(&record) {
            record.version = record
                .version
                .checked_add(1)
                .ok_or(StoreError::RevisionOverflow)?;
        }
        let projected = record.projection();
        let event = if projected == current {
            None
        } else {
            Some(match projected {
                Some(cert) => CtrlDeltaOp::UpsertCert(Box::new(cert)),
                None => CtrlDeltaOp::DeleteCert(id.clone()),
            })
        };
        Ok(Publication {
            record: Some(record),
            event,
        })
    }
}

pub(crate) fn site_changes(
    old: Option<&SiteConfig>,
    site: Option<&mut SiteConfig>,
    intents: Vec<Intent>,
) -> Result<BTreeMap<CertId, Change>, StoreError> {
    let mut changes = BTreeMap::new();
    if let Some(prior) = old {
        for id in prior.automatic_https.values() {
            changes.insert(id.clone(), Change::Site(prior.id.clone(), None));
        }
    }
    if let Some(site) = site {
        if old.is_some_and(|prior| prior.tenant_id != site.tenant_id) {
            return Err(StoreError::Conflict);
        }
        site.automatic_https.clear();
        for intent in intents {
            let plan = &intent.plan;
            if plan.slot.tenant != site.tenant_id.as_str() || plan.identity.names.is_empty() {
                return Err(StoreError::Conflict);
            }
            let id = CertId::from(plan.slot.name.as_str());
            for name in &plan.identity.names {
                if !site.hosts.contains(name)
                    || site
                        .automatic_https
                        .insert(name.clone(), id.clone())
                        .is_some()
                {
                    return Err(StoreError::Conflict);
                }
            }
            if matches!(
                changes.insert(id, Change::Site(site.id.clone(), Some(Box::new(intent)))),
                Some(Change::Site(_, Some(_)))
            ) {
                return Err(StoreError::Conflict);
            }
        }
    }
    Ok(changes)
}
