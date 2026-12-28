use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use futures_util::{StreamExt as _, stream};
use nozdormu_k8s_client::{KubeClient, LeaseConfig, LeaseTerm};
use serde_json::{Value, json};
use time::OffsetDateTime;
use tokio::sync::watch;
use zilliax::{Challenge, DnsAction, Error, Result};

use super::secrets::{Journal, Key, host_error};
use super::{Binding, HttpsPolicy};
use crate::{Gateway, Secret};

#[derive(Default, PartialEq, Eq)]
pub(crate) struct Desired {
    bindings: BTreeMap<String, Binding>,
    deadlines: BTreeMap<String, i64>,
    versions: BTreeMap<String, super::Version>,
    obsolete: Vec<(String, Key)>,
}

impl Desired {
    pub(crate) fn build(
        policy: &HttpsPolicy,
        namespace: &str,
        bindings: BTreeMap<String, Binding>,
        secrets: &[Secret],
    ) -> Self {
        let mut obsolete = Vec::new();
        let mut deadlines = BTreeMap::new();
        let mut versions = BTreeMap::new();
        for secret in secrets {
            if let Some((id, key)) = Key::owned(policy, namespace, secret) {
                if !bindings.contains_key(&id) {
                    obsolete.push((id, key));
                } else if !key.is_state()
                    && let Ok(version) = super::Version::read(secret)
                {
                    versions.insert(id, version);
                }
            }
        }
        for secret in secrets {
            if let Some((id, key)) = Key::owned(policy, namespace, secret)
                && key.is_state()
                && let Some(binding) = bindings.get(&id)
                && let Ok(record) = key.decode::<Journal>(secret)
                && record.state.intent == binding.intent
                && !record.state.withdrawn
                && record.state.proofs.is_empty()
                && record.state.pending.is_none()
                && record.state.staged.is_none()
                && record.state.active.is_some()
                && record.state.pending_targets().next().is_none()
                && record.published.is_some()
                && versions.get(&id) == record.published.as_ref()
            {
                deadlines.insert(id, record.state.next_action.unwrap_or(i64::MAX));
            }
        }
        Self {
            bindings,
            deadlines,
            versions,
            obsolete,
        }
    }
}

pub(crate) struct Controller {
    pub(super) policy: HttpsPolicy,
    pub(super) client: KubeClient,
    pub(super) election: LeaseConfig,
    desired: watch::Receiver<Option<Arc<Desired>>>,
}

pub(super) struct Writer<'a> {
    pub(super) controller: &'a Controller,
    pub(super) term: &'a LeaseTerm,
    pub(super) binding: &'a Binding,
    pub(super) observed: Option<&'a super::Version>,
}

pub(super) fn now() -> i64 {
    OffsetDateTime::now_utc().unix_timestamp()
}

impl Controller {
    pub(crate) fn spawn(
        client: KubeClient,
        election: LeaseConfig,
        policy: HttpsPolicy,
        mut leader: watch::Receiver<bool>,
        mut shutdown: watch::Receiver<bool>,
    ) -> (
        watch::Sender<Option<Arc<Desired>>>,
        tokio::task::JoinHandle<()>,
    ) {
        let (tx, desired) = watch::channel(None);
        let mut controller = Self {
            policy,
            client,
            election,
            desired,
        };
        let task = tokio::spawn(async move {
            while !*shutdown.borrow() {
                let elected = *leader.borrow_and_update();
                let reconcile = async {
                    let snapshot = controller.desired.borrow_and_update().clone();
                    if elected
                        && let Some(snapshot) = snapshot
                        && let Err(error) = controller.reconcile(&snapshot).await
                    {
                        tracing::warn!(%error, "gateway HTTPS reconciliation interrupted");
                    }
                    tokio::select! {
                        changed = controller.desired.changed() => changed.is_ok(),
                        () = tokio::time::sleep(Duration::from_secs(3)), if elected => true,
                    }
                };
                tokio::select! {
                    changed = shutdown.changed() => if changed.is_err() || *shutdown.borrow() { break; },
                    changed = leader.changed() => if changed.is_err() { break; },
                    connected = reconcile => if !connected { break; },
                }
            }
        });
        (tx, task)
    }

    async fn reconcile(&self, desired: &Desired) -> Result<()> {
        let time = now();
        let due = desired
            .bindings
            .iter()
            .filter(|(id, binding)| {
                !binding.replicas.is_empty()
                    && desired.deadlines.get(*id).is_none_or(|at| *at <= time)
            })
            .map(|(id, _)| id.clone())
            .collect::<Vec<_>>();
        if due.is_empty() && desired.obsolete.is_empty() {
            return Ok(());
        }
        let term = self
            .election
            .current_term(&self.client)
            .await
            .map_err(host_error)?
            .ok_or(Error::Conflict)?;
        for (id, key) in &desired.obsolete {
            if let Err(error) = self.remove(&term, id, key).await {
                tracing::warn!(%error,id,"withdrawal of gateway certificate deferred");
            }
        }
        let term = &term;
        stream::iter(due)
            .for_each_concurrent(8, |id| async move {
                let binding = &desired.bindings[&id];
                let writer = Writer {
                    controller: self,
                    term,
                    binding,
                    observed: desired.versions.get(&id),
                };
                if let Err(error) = writer.reconcile(&id).await {
                    tracing::warn!(%error, id, host = binding.host, "gateway certificate deferred");
                }
            })
            .await;
        Ok(())
    }

    async fn check_term(&self, term: &LeaseTerm) -> Result<()> {
        let current = self
            .election
            .current_term(&self.client)
            .await
            .map_err(host_error)?;
        if current.as_ref() != Some(term) {
            return Err(Error::Conflict);
        }
        Ok(())
    }

    async fn remove(&self, term: &LeaseTerm, id: &str, key: &Key) -> Result<()> {
        let Some(mut previous) = key.read(&self.client).await? else {
            return Ok(());
        };
        let check = async || {
            self.check_term(term).await?;
            if self
                .desired
                .borrow()
                .as_ref()
                .is_none_or(|d| d.bindings.contains_key(id))
            {
                return Err(Error::Conflict);
            }
            Ok(())
        };
        check().await?;
        if key.is_state() {
            let mut record: Journal = key.decode(&previous)?;
            record.state.withdraw();
            previous = key
                .put(&self.client, Some(&previous), key.encode(&record)?)
                .await?;
            for proof in record
                .state
                .proofs
                .values()
                .filter(|proof| proof.method == Challenge::Dns01)
            {
                proof
                    .update_dns(self.policy.acme.dns_hook.as_deref(), DnsAction::Cleanup)
                    .await?;
            }
            check().await?;
        }
        key.delete(&self.client, &previous).await
    }
}

impl Writer<'_> {
    pub(super) async fn check(&self) -> Result<()> {
        let ctrl = self.controller;
        let policy = &ctrl.policy;
        let path = format!(
            "/apis/gateway.networking.k8s.io/v1/namespaces/{}/gateways/{}",
            policy.namespace, policy.gateway
        );
        let gateway: Gateway = ctrl.client.get_json(&path).await.map_err(host_error)?;
        ctrl.check_term(self.term).await?;
        let id = &self.binding.intent.plan.slot.name;
        if gateway.metadata.uid.as_ref() != Some(&self.binding.gateway_uid)
            || gateway.metadata.generation.unwrap_or_default() != self.binding.gateway_generation
            || gateway.automatic_https_port() != Some(self.binding.advertised)
            || ctrl
                .desired
                .borrow()
                .as_ref()
                .and_then(|d| d.bindings.get(id))
                != Some(self.binding)
        {
            return Err(Error::Conflict);
        }
        Ok(())
    }

    pub(super) async fn authorize_write(&self, name: &str, exists: bool) -> Result<()> {
        let mut attrs = json!({"namespace":self.controller.policy.namespace,"resource":"secrets","verb":"create"});
        if exists {
            attrs["verb"] = json!("update");
            attrs["name"] = json!(name);
        }
        let request = json!({"kind":"SelfSubjectAccessReview","apiVersion":"authorization.k8s.io/v1","spec":{"resourceAttributes":attrs}});
        let response: Value = self
            .controller
            .client
            .create_json(
                "/apis/authorization.k8s.io/v1/selfsubjectaccessreviews",
                &request,
            )
            .await
            .map_err(host_error)?;
        if response["status"]["allowed"] != true {
            return Err(Error::Policy("serving Secret write denied"));
        }
        Ok(())
    }
}
