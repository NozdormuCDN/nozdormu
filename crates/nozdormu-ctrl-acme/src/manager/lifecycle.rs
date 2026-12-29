use futures_util::{StreamExt, stream};
use std::collections::BTreeMap;
use std::time::Duration;

use lers::core::{CheckOutcome, HttpTransport, RenewalReason};
use lers::crypto::KeyAlgorithm;
use lers::proto::{ChallengeToken, JwkThumbprint, SubjectId};
use lers::solver::{ChallengeContext, ChallengeLease, ChallengeSolver};
use lers::storage::CertMetadata;
use nozdormu_ctrl_store::{
    CertificateLifecycle, SecretAad, StoreError, bytes_to_hex, random_bytes, sha256_hex,
};
use nozdormu_proto::{CertId, CertificatePolicy, SealedBlob, TenantId};
use time::OffsetDateTime;
use tokio::sync::watch;
use tracing::warn;
use url::Url;
use zeroize::Zeroizing;
use zilliax::hosted::{
    Intent, Managed, Proof,
    acme::{Host, Issuer},
};
use zilliax::{Chain, Challenge, Error, Identity, Plan, Slot, Source, Trust};

use super::{AcmeError, AcmeManager, RenewalCheckReport, RenewalLoopHandle};

fn now() -> i64 {
    OffsetDateTime::now_utc().unix_timestamp()
}

struct Controller<'a, T: HttpTransport> {
    manager: &'a AcmeManager<T>,
    record: CertificateLifecycle,
    leases: BTreeMap<String, ChallengeLease>,
}

fn host_error(err: impl std::fmt::Display) -> Error {
    Error::Host(err.to_string())
}

impl<T: HttpTransport + Clone + 'static> Host<SealedBlob> for Controller<'_, T> {
    async fn checkpoint(&mut self, state: &Managed<SealedBlob>) -> zilliax::Result<()> {
        let store = self.manager.hub.store();
        loop {
            let mut next = self.record.clone();
            next.state.checkpoint(state, now())?;
            match store.commit_certificate_lifecycle(next).await {
                Ok(saved) => {
                    if saved.revision != self.record.revision {
                        self.manager.hub.notify_revision();
                    }
                    self.record = saved;
                    return Ok(());
                }
                Err(StoreError::Conflict) => {
                    let prior = self.record.version;
                    self.record = store
                        .get_certificate_lifecycle(&self.record.id())
                        .await
                        .map_err(host_error)?
                        .ok_or(Error::Conflict)?;
                    if self.record.version == prior {
                        return Err(Error::Conflict);
                    }
                }
                Err(e) => return Err(host_error(e)),
            }
        }
    }

    async fn publish(&mut self, proof: &Proof) -> zilliax::Result<()> {
        self.manager
            .authorize(
                &self.record.tenant(),
                &self.record.state.intent.plan.identity,
            )
            .await
            .map_err(host_error)?;
        let subject = SubjectId::try_new(&proof.host).map_err(host_error)?;
        let token = ChallengeToken::try_new(&proof.token).map_err(host_error)?;
        let thumbprint = proof
            .authorization
            .strip_prefix(&proof.token)
            .and_then(|rest| rest.strip_prefix('.'))
            .ok_or(Error::Challenge("proof token mismatch"))?;
        let ctx = ChallengeContext::new(
            subject,
            token,
            &JwkThumbprint::try_new(thumbprint).map_err(host_error)?,
        );
        let ttl = self.manager.config.challenge_ttl_secs.min(
            u64::try_from(proof.expires - now()).map_err(|_| Error::Challenge("expired proof"))?,
        );
        let delivery = Some((
            proof.id.clone(),
            self.record.state.intent.plan.targets.clone(),
        ));
        let lease = match proof.method {
            Challenge::Http01 => {
                let mut solver = self.manager.http01_solver().with_ttl_secs(ttl);
                solver.delivery = delivery;
                solver.present(&ctx).await
            }
            Challenge::TlsAlpn01 => {
                let mut solver = self.manager.tls_alpn01_solver().with_ttl_secs(ttl);
                solver.delivery = delivery;
                solver.present(&ctx).await
            }
            Challenge::Dns01 => {
                if let Some(solver) = &self.manager.dns01_solver {
                    solver.present(&ctx).await
                } else {
                    let mut solver = self
                        .manager
                        .self_hosted_dns01_solver(self.record.tenant())
                        .with_ttl_secs(ttl);
                    solver.owner = Some(proof.id.clone());
                    solver.present(&ctx).await
                }
            }
            Challenge::Auto => return Err(Error::Challenge("unresolved challenge")),
        }
        .map_err(host_error)?;
        self.leases.insert(proof.id.clone(), lease);
        Ok(())
    }

    async fn cleanup(&mut self, proof: &Proof) -> zilliax::Result<()> {
        if let Some(lease) = self.leases.remove(&proof.id) {
            return lease.release().await.map_err(host_error);
        }
        if proof.method == Challenge::Dns01 {
            self.manager
                .hub
                .remove_dns_challenge(&proof.id)
                .await
                .map_err(host_error)
        } else {
            self.manager
                .hub
                .remove_challenge(&proof.id)
                .await
                .map_err(host_error)
        }
    }
}

impl<T: HttpTransport + Clone + 'static> AcmeManager<T> {
    pub(super) async fn authorize(
        &self,
        tenant: &TenantId,
        identity: &Identity,
    ) -> Result<CertificatePolicy, AcmeError> {
        let entry = self
            .hub
            .store()
            .get_tenant(tenant)
            .await?
            .filter(|entry| entry.enabled)
            .ok_or_else(|| AcmeError::Unauthorized(tenant.to_string()))?;
        let policy = match entry.certificates {
            Some(policy) => policy,
            None if identity.profile == zilliax::Profile::Client => CertificatePolicy {
                domains: std::collections::BTreeSet::new(),
                targets: None,
            },
            None => return Err(AcmeError::Unauthorized(tenant.to_string())),
        };
        if let Some(name) = identity.names.iter().find(|name| !policy.allows(name)) {
            return Err(AcmeError::Unauthorized(name.clone()));
        }
        Ok(policy)
    }

    async fn preflight(&self, tenant: &TenantId, intent: &Intent) -> Result<(), AcmeError> {
        if intent.challenge == Challenge::Dns01 && self.dns01_solver.is_none() {
            let solver = self.self_hosted_dns01_solver(tenant.clone());
            for name in &intent.plan.identity.names {
                let subject = SubjectId::try_new(name)?;
                let fqdn = subject
                    .as_dns()
                    .ok_or_else(|| AcmeError::InvalidInput("DNS-01 requires a DNS name".into()))?
                    .acme_challenge_fqdn()?;
                solver
                    .resolve_target_fqdn(&fqdn)
                    .await
                    .map_err(|e| AcmeError::InvalidInput(e.to_string()))?;
            }
        }
        Ok(())
    }

    pub(super) async fn intent(
        &self,
        tenant: &TenantId,
        id: Option<CertId>,
        identity: Identity,
        source: Source,
        challenge: Challenge,
        account: Option<KeyAlgorithm>,
    ) -> Result<Intent, AcmeError> {
        let policy = self.authorize(tenant, &identity).await?;
        let domain = match source {
            Source::Private => "private",
            Source::Acme { .. } => "public",
            _ => return Err(AcmeError::InvalidInput("unsupported issuer".into())),
        };
        let id = id.unwrap_or_else(|| {
            let key = format!(
                "{tenant}/{domain}/{:?}/{:?}",
                identity.algorithm, identity.names
            );
            CertId::new(format!("cert_{}", &sha256_hex(key.as_bytes())[..32]))
        });
        let plan = Plan {
            slot: Slot::new(tenant.as_str(), domain, id.as_str())?,
            identity,
            source,
            targets: self.hub.store().certificate_targets(policy.targets).await?,
        };
        let intent = Intent::new(
            plan,
            challenge,
            account
                .unwrap_or(self.config.default_account_key_algorithm)
                .try_into()?,
        )?;
        if self
            .hub
            .store()
            .get_certificate_lifecycle(&id)
            .await?
            .is_none_or(|r| r.state.withdrawn || !r.state.intent.same_issuance(&intent))
        {
            self.preflight(tenant, &intent).await?;
        }
        Ok(intent)
    }

    pub(super) async fn ensure(&self, intent: Intent) -> Result<CertificateLifecycle, AcmeError> {
        let id = CertId::from(intent.plan.slot.name.as_str());
        let store = self.hub.store();
        let deadline = tokio::time::Instant::now() + self.config.issue_options.timeout;
        loop {
            let record = if let Some(mut existing) = store.get_certificate_lifecycle(&id).await? {
                if !existing.state.intent.same_issuance(&intent) {
                    return Err(StoreError::Conflict.into());
                }
                existing.state.reconcile(intent.clone())?;
                existing
            } else {
                if store.get_certificate(&id).await?.is_some() {
                    return Err(StoreError::Conflict.into());
                }
                CertificateLifecycle::new(intent.clone())
            };
            if record.state.due(now()) {
                let prior = record.version;
                match Box::pin(self.drive(record)).await {
                    Err(AcmeError::Store(StoreError::Conflict))
                        if tokio::time::Instant::now() < deadline =>
                    {
                        if store
                            .get_certificate_lifecycle(&id)
                            .await?
                            .is_none_or(|r| r.version == prior)
                        {
                            return Err(StoreError::Conflict.into());
                        }
                    }
                    result => return result,
                }
            } else if record.state.serving().is_some() {
                return Ok(store.commit_certificate_lifecycle(record).await?);
            } else if let Some(at) = record.state.next_action.filter(|at| *at > now()) {
                return Err(Error::RetryAt(at).into());
            } else if let Some(pending) = record.state.pending.as_ref()
                && record.state.next_action.is_none()
            {
                return Err(Error::Uncertain(pending.operation.clone()).into());
            }
            if tokio::time::Instant::now() >= deadline {
                return Err(Error::Busy.into());
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }

    pub(super) fn open_key(
        &self,
        aad: SecretAad<'_>,
        blob: &SealedBlob,
    ) -> Result<Zeroizing<String>, StoreError> {
        let raw = self.hub.cipher().open_text(aad, blob)?;
        Ok(Zeroizing::new(raw.expose_secret().to_owned()))
    }

    pub(super) fn leaf_trust(&self) -> zilliax::Result<Trust> {
        if self.config.leaf_roots.is_empty() {
            Ok(Trust::public())
        } else {
            Trust::from_der(&self.config.leaf_roots)
        }
    }

    async fn issuer(
        &self,
        source: &Source,
        algorithm: zilliax::Algorithm,
    ) -> Result<Issuer<T>, AcmeError> {
        let Source::Acme { directory } = source else {
            return Err(AcmeError::InvalidInput("missing ACME issuer".into()));
        };
        let url = Url::parse(directory).map_err(|e| AcmeError::InvalidInput(e.to_string()))?;
        Ok(Issuer::new(
            self.client(&url, algorithm.into()).await?,
            self.config.issue_options,
            self.config.renewal_policy,
        ))
    }

    async fn drive(
        &self,
        mut record: CertificateLifecycle,
    ) -> Result<CertificateLifecycle, AcmeError> {
        let store = self.hub.store();
        let tenant = record.tenant();
        let id = record.id();
        let instant = now();
        let ttl = u32::try_from(self.config.issue_options.timeout.as_secs())
            .unwrap_or(u32::MAX)
            .saturating_add(60);
        let epoch = record
            .state
            .claim(&bytes_to_hex(&random_bytes::<12>()?), instant, ttl)?;
        let refresh = record.state.refresh_due(instant);
        let origin = record.origin_pool();
        let aad = match &origin {
            Some(pool) => SecretAad::upstream_origin_mtls(tenant.as_str(), pool.as_str()),
            None => SecretAad::certificate_key(tenant.as_str(), id.as_str()),
        };
        if !refresh && record.state.pending.is_none() {
            let algorithm = record.state.intent.plan.identity.algorithm;
            let key = tokio::task::spawn_blocking(move || algorithm.private_key_pem())
                .await
                .map_err(StoreError::TaskJoin)??;
            record
                .state
                .prepare(epoch, self.hub.cipher().seal(aad, key.as_bytes())?, instant)?;
        }
        let mut record = store.commit_certificate_lifecycle(record).await?;
        let mut key = record
            .state
            .pending
            .as_ref()
            .map(|p| self.open_key(aad, &p.key))
            .transpose()?;
        let mut state = record.state.clone();
        let result = async {
            self.authorize(&tenant, &state.intent.plan.identity).await?;
            if state.intent.plan.source == Source::Private {
                let ca = self.hub.cluster_ca();
                let issuer = if origin.is_some() {
                    ca.origin_issuer(&tenant).await
                } else {
                    ca.site_issuer(&tenant).await
                }
                .map_err(|err| AcmeError::Authority(err.to_string()))?;
                state.issue_private(
                    epoch,
                    &issuer,
                    key.take().ok_or(Error::Conflict)?,
                    OffsetDateTime::now_utc(),
                )?;
                return Ok::<_, AcmeError>(None);
            }
            if !refresh && state.order_url().is_none() {
                self.preflight(&tenant, &state.intent).await?;
            }
            let issuer = self
                .issuer(&state.intent.plan.source, state.intent.account_algorithm)
                .await?;
            if refresh {
                let chain = Chain::from_pem(&state.serving().ok_or(Error::Conflict)?.chain_pem)?;
                let (renew_at, ari_at) = issuer.schedule(&chain).await?;
                state.reschedule(epoch, now(), renew_at, ari_at)?;
                return Ok(None);
            }
            Ok(Some((issuer, self.leaf_trust()?)))
        }
        .await;
        if let Err(err) = &result {
            state.failed(epoch, now(), &err.to_string(), None)?;
        }
        if refresh {
            record.state = state;
            let record = store.commit_certificate_lifecycle(record).await?;
            result?;
            return Ok(record);
        }
        let mut host = Controller {
            manager: self,
            record,
            leases: BTreeMap::new(),
        };
        match result {
            Ok(Some((issuer, roots))) => {
                issuer
                    .drive(
                        &mut state,
                        epoch,
                        &mut host,
                        key.ok_or(Error::Conflict)?,
                        &roots,
                    )
                    .await?;
            }
            outcome => {
                host.checkpoint(&state).await?;
                outcome?;
            }
        }
        Ok(host.record)
    }

    pub(super) async fn desired(
        &self,
        record: &CertificateLifecycle,
    ) -> Result<Option<Intent>, AcmeError> {
        let mut intent = if record.is_resolver() {
            let Some(binding) = self
                .config
                .resolver
                .as_ref()
                .filter(|r| r.intent.plan.slot == record.state.intent.plan.slot)
            else {
                return Ok(None);
            };
            binding.intent.clone()
        } else if record.state.withdrawn {
            let Some(pool) = record.origin_pool() else {
                return Ok(None);
            };
            if self
                .hub
                .store()
                .get_upstream_pool(&pool)
                .await?
                .is_none_or(|p| p.managed_origin() != Some(&record.id()))
            {
                return Ok(None);
            }
            record.state.intent.clone()
        } else {
            record.state.intent.clone()
        };
        match self
            .authorize(&record.tenant(), &intent.plan.identity)
            .await
        {
            Ok(policy) => {
                if !record.is_resolver() {
                    intent.plan.targets =
                        self.hub.store().certificate_targets(policy.targets).await?;
                }
                Ok(Some(intent))
            }
            Err(AcmeError::Unauthorized(_)) => Ok(None),
            Err(err) => Err(err),
        }
    }

    async fn reconcile(
        &self,
        mut record: CertificateLifecycle,
    ) -> Result<Option<RenewalCheckReport>, AcmeError> {
        let tenant = record.tenant();
        let store = self.hub.store();
        if let Some(intent) = self.desired(&record).await? {
            if record.state.withdrawn || record.state.intent != intent {
                record.state.reconcile(intent)?;
                record = store.commit_certificate_lifecycle(record).await?;
            }
        } else if !record.state.withdrawn {
            if record.version == 0 {
                return Ok(None);
            }
            record.state.withdraw();
            record = store.commit_certificate_lifecycle(record).await?;
        }
        if !record.state.proofs.is_empty()
            && (record.state.pending.is_none()
                || record.state.due(now())
                || record.state.next_action.is_none())
        {
            let mut host = Controller {
                manager: self,
                record,
                leases: BTreeMap::new(),
            };
            for proof in host.record.state.proofs.clone().into_values() {
                host.cleanup(&proof).await?;
                host.record.state.proofs.remove(&proof.id);
            }
            record = store.commit_certificate_lifecycle(host.record).await?;
        }
        let mut changed = false;
        for revocation in record
            .state
            .revocations
            .values_mut()
            .filter(|r| r.retry_at.is_some_and(|at| at <= now()))
        {
            let result = async {
                self.issuer(&revocation.source, revocation.account_algorithm)
                    .await?
                    .revoke(revocation)
                    .await?;
                Ok::<_, AcmeError>(())
            }
            .await;
            if let Err(err) = result {
                warn!(error=%err,"issuer revocation deferred");
            }
            changed = true;
        }
        if changed {
            record = store.commit_certificate_lifecycle(record).await?;
        }
        if record.state.withdrawn {
            return Ok(None);
        }
        let before = record.state.serving().map(|m| m.version.generation);
        if record.state.due(now()) {
            record = Box::pin(self.drive(record)).await?;
        }
        let Some(next) = record
            .state
            .next_action
            .into_iter()
            .chain(record.state.revocations.values().filter_map(|r| r.retry_at))
            .min()
        else {
            return Ok(None);
        };
        let at = OffsetDateTime::from_unix_timestamp(next)
            .map_err(|e| AcmeError::InvalidInput(e.to_string()))?;
        let outcome = if let Some(current) = record.state.serving()
            && Some(current.version.generation) != before
        {
            let der = Chain::from_pem(current.chain_pem.clone())?.der()?;
            CheckOutcome::Renewed {
                metadata: CertMetadata::from_leaf_der(&der[0])?,
            }
        } else if record.state.failures > 0 {
            CheckOutcome::BackingOff { until: at }
        } else {
            CheckOutcome::Scheduled {
                at,
                reason: RenewalReason::Threshold,
            }
        };
        Ok(Some(RenewalCheckReport {
            cert_id: record.id(),
            tenant_id: tenant,
            outcome,
            next_check: at,
        }))
    }

    #[doc = "Reconcile stored work including operations recovered after leadership changes."]
    pub async fn check_renewals(&self) -> Vec<RenewalCheckReport> {
        let mut reports = Vec::new();
        let mut records = match self.hub.store().list_certificate_lifecycles(None).await {
            Ok(records) => records,
            Err(err) => {
                warn!(error=%err,"cannot read certificate lifecycles");
                return reports;
            }
        };
        if let Some(binding) = &self.config.resolver
            && !records
                .iter()
                .any(|r| r.state.intent.plan.slot == binding.intent.plan.slot)
        {
            records.push(CertificateLifecycle::new(binding.intent.clone()));
        }
        let mut work = stream::iter(records)
            .map(|record| async move { (record.id(), self.reconcile(record).await) })
            .buffer_unordered(8);
        while let Some((id, outcome)) = work.next().await {
            match outcome {
                Ok(Some(report)) => reports.push(report),
                Ok(None) | Err(AcmeError::Store(StoreError::Conflict)) => {}
                Err(err) => {
                    warn!(certificate=%id,error=%err,"certificate reconciliation failed");
                    if let Ok(Some(saved)) = self.hub.store().get_certificate_lifecycle(&id).await
                        && let Some(next) = saved.state.next_action
                        && let Ok(at) = OffsetDateTime::from_unix_timestamp(next)
                    {
                        reports.push(RenewalCheckReport {
                            cert_id: id,
                            tenant_id: saved.tenant(),
                            outcome: CheckOutcome::BackingOff { until: at },
                            next_check: at,
                        });
                    }
                }
            }
        }
        reports
    }

    #[doc = "Wake the owner after committing desired state."]
    pub fn wake(&self) {
        self.hub.certificate_notify().notify_one();
    }

    #[doc = "Process durable deadlines and accepted site mutations on the host runtime."]
    #[must_use]
    pub fn spawn_renewal_loop(&self) -> RenewalLoopHandle {
        let (shutdown_tx, mut shutdown) = watch::channel(false);
        let manager = self.clone();
        let task = tokio::spawn(async move {
            let interval = manager
                .config
                .renewal_check_interval
                .max(Duration::from_millis(50));
            let mut wait = Duration::ZERO;
            loop {
                tokio::select! {
                    biased;
                    _ = shutdown.changed() => break,
                    () = manager.hub.certificate_notify().notified() => {},
                    () = tokio::time::sleep(wait) => {},
                }
                let reports = manager.check_renewals().await;
                let clock = OffsetDateTime::now_utc();
                wait = reports
                    .into_iter()
                    .filter_map(|r| Duration::try_from(r.next_check - clock).ok())
                    .min()
                    .unwrap_or(interval)
                    .clamp(Duration::from_millis(50), interval);
            }
        });
        RenewalLoopHandle {
            shutdown_tx,
            task: Some(task),
        }
    }
}
