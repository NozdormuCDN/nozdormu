mod metrics;

pub(crate) use metrics::CertificateMetrics;
pub use metrics::{CertificateActivity, CertificateSamples};

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use nozdormu_proto::{
    CertId, CertSource, CertificateBundleDto, CertificateDelivery, Revision, SealedBlob,
    SiteConfig, SiteId, TenantId,
};
use serde::{Deserialize, Serialize};
use zilliax::{
    Source,
    hosted::{Intent, Managed},
};

use crate::{StoreError, UpstreamPoolConfig, types::CtrlDeltaOp};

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
    #[doc = "Cumulative measurements across owners and renewals."]
    #[serde(default)]
    pub activity: CertificateActivity,
    #[serde(default)]
    queued_at_ms: Option<u64>,
    #[serde(default)]
    published_at_ms: Option<u64>,
}

impl CertificateLifecycle {
    #[doc = "Controller-only trust domain and delivery target for DoT and DoH."]
    pub const RESOLVER: &'static str = "embedded-dns";

    #[doc = "Whether this identity belongs exclusively to the control plane."]
    #[must_use]
    pub fn is_resolver(&self) -> bool {
        self.state.intent.plan.slot.domain == Self::RESOLVER
    }

    #[doc = "Create an uncommitted certificate binding."]
    #[must_use]
    pub fn new(intent: Intent) -> Self {
        Self {
            version: 0,
            revision: Revision::ZERO,
            owners: BTreeSet::new(),
            state: Managed::new(intent),
            activity: CertificateActivity::default(),
            queued_at_ms: None,
            published_at_ms: None,
        }
    }

    #[doc = "Return the persisted certificate identifier."]
    #[must_use]
    pub fn id(&self) -> CertId {
        if let Some(pool) = self.origin_pool() {
            return CertId::origin(&self.tenant(), &pool);
        }
        CertId::from(self.state.intent.plan.slot.name.as_str())
    }

    #[doc = "Return the immutable tenant identity."]
    #[must_use]
    pub fn tenant(&self) -> TenantId {
        TenantId::from(self.state.intent.plan.slot.tenant.as_str())
    }

    fn validate_write(
        &self,
        old: Option<&Self>,
        metrics: &CertificateMetrics,
    ) -> Result<(), StoreError> {
        if self.version != old.map_or(0, |r| r.version)
            || old.is_some_and(|r| {
                self.state.epoch < r.state.epoch
                    || self.state.generation < r.state.generation
                    || self.state.deployment < r.state.deployment
            })
        {
            metrics.stale_write();
            return Err(StoreError::Conflict);
        }
        if self.activity != old.map_or_else(CertificateActivity::default, |r| r.activity)
            || old.map_or_else(
                || !self.owners.is_empty(),
                |r| {
                    r.state.intent.plan.slot != self.state.intent.plan.slot
                        || r.owners != self.owners
                },
            )
        {
            return Err(StoreError::Conflict);
        }
        Ok(())
    }

    fn source(&self) -> CertSource {
        match self.state.intent.plan.source {
            Source::Acme { .. } => CertSource::Acme,
            Source::External { .. } => CertSource::Custom,
            Source::Private | Source::Csr { .. } => CertSource::Private,
        }
    }

    pub(crate) fn validate_grant(
        &self,
        tenant: Option<&nozdormu_proto::TenantConfig>,
    ) -> Result<(), StoreError> {
        let tenant = tenant.filter(|t| t.enabled).ok_or(StoreError::Conflict)?;
        let plan = &self.state.intent.plan;
        if let Some(pool) = self.origin_pool() {
            if !self.owners.is_empty()
                || self.state.intent
                    != Self::origin_intent(&tenant.id, &pool, plan.targets.clone())?
                || tenant
                    .certificates
                    .as_ref()
                    .and_then(|p| p.targets.as_ref())
                    .is_some_and(|grant| !plan.targets.is_subset(grant))
            {
                return Err(StoreError::Conflict);
            }
            return Ok(());
        }
        let policy = tenant.certificates.as_ref().ok_or(StoreError::Conflict)?;
        if plan.identity.names.iter().any(|host| !policy.allows(host)) {
            return Err(StoreError::Conflict);
        }
        if self.is_resolver() {
            if !self.owners.is_empty()
                || self.source() != CertSource::Acme
                || self.state.intent.challenge != zilliax::Challenge::Dns01
                || plan.targets.len() != 1
                || !plan.targets.contains(Self::RESOLVER)
            {
                return Err(StoreError::Conflict);
            }
        } else if policy
            .targets
            .as_ref()
            .is_some_and(|targets| !plan.targets.is_subset(targets))
        {
            return Err(StoreError::Conflict);
        }
        Ok(())
    }

    #[doc = "Resolve exactly the hosts shared by a site and its approved identities."]
    #[doc = "# Errors"]
    #[doc = "Rejects cross-tenant, unmatched or ambiguous bindings."]
    pub fn bindings(
        site: &SiteConfig,
        intents: &[Intent],
    ) -> Result<BTreeMap<String, CertId>, StoreError> {
        let mut bindings = BTreeMap::new();
        for intent in intents {
            let plan = &intent.plan;
            let count = bindings.len();
            if plan.slot.tenant != site.tenant_id.as_str()
                || matches!(plan.slot.domain.as_str(), Self::RESOLVER | Self::ORIGIN)
            {
                return Err(StoreError::Conflict);
            }
            for name in plan
                .identity
                .names
                .iter()
                .filter(|name| site.hosts.contains(name))
            {
                if bindings
                    .insert(name.clone(), CertId::from(plan.slot.name.as_str()))
                    .is_some()
                {
                    return Err(StoreError::Conflict);
                }
            }
            if count == bindings.len() {
                return Err(StoreError::Conflict);
            }
        }
        Ok(bindings)
    }

    #[doc = "Derive the encrypted WatchHub projection from the serving generation."]
    #[must_use]
    pub fn projection(&self) -> Option<CertificateBundleDto> {
        if self.is_resolver() || self.origin_pool().is_some() {
            return None;
        }
        self.bundle()
    }

    pub(crate) fn bundle(&self) -> Option<CertificateBundleDto> {
        let serving = self.state.serving()?;
        let plan = &self.state.intent.plan;
        Some(CertificateBundleDto {
            id: self.id(),
            tenant_id: self.tenant(),
            subjects: plan.identity.names.iter().cloned().collect(),
            chain_pem: serving.chain_pem.clone(),
            encrypted_key: serving.key.clone(),
            not_after_unix: serving.version.info.not_after,
            source: self.source(),
            delivery: Some(CertificateDelivery {
                operation: serving.version.operation.clone(),
                deployment: self.state.deployment,
                targets: plan.targets.clone(),
            }),
        })
    }
}

pub(crate) enum Change {
    Save(Box<CertificateLifecycle>, Arc<CertificateMetrics>),
    Adopt(Box<CertificateLifecycle>, Box<CertificateBundleDto>),
    Site(SiteId, Option<Box<Intent>>),
    Pool {
        next: Option<Box<UpstreamPoolConfig>>,
        redeploy: bool,
    },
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
        origin: Option<UpstreamPoolConfig>,
    ) -> Result<Publication, StoreError> {
        let adopting = matches!(self, Self::Adopt(..));
        let mut pool_event = None;
        let mut record = match self {
            Self::Pool { next, redeploy } => {
                let (record, event) = CertificateLifecycle::edit_pool(old, next, redeploy)?;
                pool_event = Some(event);
                record
            }
            Self::External(value) => return Publication::external(id, value, old, current),
            Self::Adopt(record, mut expected) => {
                if old.is_some()
                    || record.version != 0
                    || !record.owners.is_empty()
                    || current.as_ref() != Some(&expected)
                    || expected.source != CertSource::Acme
                {
                    return Err(StoreError::Conflict);
                }
                let mut projection = record.projection().ok_or(StoreError::Conflict)?;
                projection.delivery = None;
                expected.subjects.sort();
                if projection != *expected {
                    return Err(StoreError::Conflict);
                }
                *record
            }
            Self::Save(record, metrics) => {
                record.validate_write(old, &metrics)?;
                if let Some(mut pool) = origin {
                    let original = pool.clone();
                    pool.bind_origin(&record)?;
                    if original != pool {
                        pool_event = Some(CtrlDeltaOp::UpsertUpstream(Box::new(pool)));
                    }
                } else if record.origin_pool().is_some() {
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
        if record.id() != *id || (!adopting && current.is_some() && old.is_none()) {
            return Err(StoreError::Conflict);
        }
        record.revision = old.map_or(Revision::ZERO, |r| r.revision);
        if old != Some(&record) {
            record.measure(old, crate::now_unix_ms());
            record.version = record
                .version
                .checked_add(1)
                .ok_or(StoreError::RevisionOverflow)?;
        }
        let projected = record.projection();
        let event = if record.origin_pool().is_some() {
            pool_event
        } else if projected == current {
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
        site.automatic_https = CertificateLifecycle::bindings(site, &intents)?;
        for intent in intents {
            let id = CertId::from(intent.plan.slot.name.as_str());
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

#[doc = "Return the serving key algorithm label from the certificate SPKI."]
#[must_use]
pub fn detect_cert_key_algorithm_from_pem(chain_pem: &str) -> Option<String> {
    let certs = zilliax::Chain::from_pem(chain_pem).ok()?.der().ok()?;
    let leaf_der = certs.first()?;
    let (_, x509) = x509_parser::parse_x509_certificate(leaf_der.as_ref()).ok()?;
    let spki = x509.public_key();
    let oid = spki.algorithm.algorithm.to_id_string();
    match oid.as_str() {
        "2.16.840.1.101.3.4.3.17" => Some("ml-dsa-44".to_owned()),
        "2.16.840.1.101.3.4.3.18" => Some("ml-dsa-65".to_owned()),
        "2.16.840.1.101.3.4.3.19" => Some("ml-dsa-87".to_owned()),
        "1.3.101.112" => Some("ed25519".to_owned()),
        "1.2.840.10045.2.1" => {
            let curve_oid = spki
                .algorithm
                .parameters
                .as_ref()
                .and_then(|any| any.as_oid().ok())
                .map(|o| o.to_id_string());
            match curve_oid.as_deref() {
                Some("1.2.840.10045.3.1.7") => Some("ec-p256".to_owned()),
                Some("1.3.132.0.34") => Some("ec-p384".to_owned()),
                Some("1.3.132.0.35") => Some("ec-p521".to_owned()),
                _ => Some("ecdsa".to_owned()),
            }
        }
        "1.2.840.113549.1.1.1" => match spki.parsed() {
            Ok(x509_parser::public_key::PublicKey::RSA(rsa)) => {
                let bits = rsa.key_size();
                match bits {
                    2048 => Some("rsa2048".to_owned()),
                    3072 => Some("rsa3072".to_owned()),
                    4096 => Some("rsa4096".to_owned()),
                    other if other > 0 => Some(format!("rsa{other}")),
                    _ => Some("rsa".to_owned()),
                }
            }
            _ => Some("rsa".to_owned()),
        },
        _ => None,
    }
}

pub(crate) struct Reservation {
    id: CertId,
    tenant: TenantId,
    subjects: BTreeSet<String>,
    private_trust: bool,
    family: Option<zilliax::Algorithm>,
}

impl Reservation {
    fn managed(record: &CertificateLifecycle) -> Self {
        use zilliax::Algorithm::{MlDsa44, MlDsa65, MlDsa87};
        let plan = &record.state.intent.plan;
        Self {
            id: record.id(),
            tenant: record.tenant(),
            subjects: plan.identity.names.clone(),
            private_trust: record.source() == CertSource::Private,
            family: match plan.identity.algorithm {
                alg @ (MlDsa44 | MlDsa65 | MlDsa87) => Some(alg),
                _ => None,
            },
        }
    }

    fn external(cert: &CertificateBundleDto) -> Self {
        Self {
            id: cert.id.clone(),
            tenant: cert.tenant_id.clone(),
            subjects: cert.subjects.iter().cloned().collect(),
            private_trust: cert.source == CertSource::Private,
            family: match detect_cert_key_algorithm_from_pem(&cert.chain_pem).as_deref() {
                Some("ml-dsa-44") => Some(zilliax::Algorithm::MlDsa44),
                Some("ml-dsa-65") => Some(zilliax::Algorithm::MlDsa65),
                Some("ml-dsa-87") => Some(zilliax::Algorithm::MlDsa87),
                _ => None,
            },
        }
    }

    pub(crate) fn check_managed(&self, payload: &[u8]) -> Result<(), StoreError> {
        let record: CertificateLifecycle = serde_json::from_slice(payload)?;
        if !record.state.withdrawn && !record.is_resolver() && record.origin_pool().is_none() {
            self.check(&Self::managed(&record))?;
        }
        Ok(())
    }
    pub(crate) fn check_external(&self, payload: &[u8]) -> Result<(), StoreError> {
        let cert: CertificateBundleDto = serde_json::from_slice(payload)?;
        if cert.delivery.is_none()
            && cert
                .subjects
                .iter()
                .any(|name| self.subjects.contains(name))
        {
            self.check(&Self::external(&cert))?;
        }
        Ok(())
    }
    fn check(&self, other: &Self) -> Result<(), StoreError> {
        if self.id != other.id
            && !self.subjects.is_disjoint(&other.subjects)
            && (self.tenant != other.tenant
                || self.private_trust != other.private_trust
                || self.family == other.family)
        {
            return Err(StoreError::Conflict);
        }
        Ok(())
    }
}

impl Publication {
    fn external(
        id: &CertId,
        value: Option<Box<CertificateBundleDto>>,
        old: Option<&CertificateLifecycle>,
        current: Option<CertificateBundleDto>,
    ) -> Result<Self, StoreError> {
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
        Ok(Publication {
            record: None,
            event,
        })
    }

    pub(crate) fn reservation(&self, prior: Option<&CertificateLifecycle>) -> Option<Reservation> {
        if let Some(entry) = &self.record {
            if entry.is_resolver()
                || entry.origin_pool().is_some()
                || entry.state.withdrawn
                || prior.is_some_and(|old| {
                    !old.state.withdrawn && old.state.intent.same_issuance(&entry.state.intent)
                })
            {
                return None;
            }
            return Some(Reservation::managed(entry));
        }
        if let Some(CtrlDeltaOp::UpsertCert(cert)) = &self.event {
            return Some(Reservation::external(cert));
        }
        None
    }
}

pub(crate) fn access_changed(
    prior: Option<&nozdormu_proto::TenantConfig>,
    next: Option<&nozdormu_proto::TenantConfig>,
) -> bool {
    let scope =
        |tenant: &nozdormu_proto::TenantConfig| (tenant.enabled, tenant.certificates.clone());
    prior.map(scope) != next.map(scope)
}
