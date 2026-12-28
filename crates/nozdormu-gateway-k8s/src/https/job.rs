use std::net::SocketAddr;
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use futures_util::{StreamExt as _, stream};
use lers::core::IssueOptions;
use nozdormu_proto::{SecretText, tls::pqc_priority_provider};
use time::OffsetDateTime;
use zeroize::Zeroizing;
use zilliax::hosted::{Managed, Observation, acme::Host};
use zilliax::probe::{ServingListeners, ServingProbe};
use zilliax::{Chain, Challenge, DnsAction, Error, Proof, Result, Source, fingerprint};

use super::controller::{Writer, now};
use super::secrets::{Journal, Key, Version, host_error};
use crate::Secret;

struct Job<'a> {
    writer: &'a Writer<'a>,
    key: Key,
    previous: Option<Secret>,
    published: Option<Version>,
}

impl Host<SecretText> for Job<'_> {
    async fn checkpoint(&mut self, state: &Managed<SecretText>) -> Result<()> {
        let desired = self.key.encode(&Journal {
            state: state.clone(),
            published: self.published.clone(),
        })?;
        self.writer.check().await?;
        self.previous = Some(
            self.key
                .put(
                    &self.writer.controller.client,
                    self.previous.as_ref(),
                    desired,
                )
                .await?,
        );
        Ok(())
    }

    async fn publish(&mut self, proof: &Proof) -> Result<()> {
        self.writer.check().await?;
        let binding = self.writer.binding;
        if proof.method == Challenge::Dns01 {
            return proof
                .update_dns(
                    self.writer.controller.policy.acme.dns_hook.as_deref(),
                    DnsAction::Present,
                )
                .await;
        }
        let port = match proof.method {
            Challenge::Http01 => binding.http_port,
            Challenge::TlsAlpn01 => binding.https_port,
            _ => return Err(Error::Challenge("missing proof method")),
        };
        let verify = async {
            let mut pending = binding
                .replicas
                .values()
                .map(|ip| SocketAddr::new(*ip, port))
                .collect::<Vec<_>>();
            while !pending.is_empty() {
                self.writer.check().await?;
                pending = stream::iter(pending)
                    .map(|address| async move {
                        proof
                            .verify_listener(pqc_priority_provider(), address)
                            .await
                            .err()
                            .map(|_| address)
                    })
                    .buffer_unordered(16)
                    .filter_map(std::future::ready)
                    .collect()
                    .await;
                if !pending.is_empty() {
                    tokio::time::sleep(Duration::from_millis(250)).await;
                }
            }
            Ok(())
        };
        tokio::time::timeout(Duration::from_secs(45), verify)
            .await
            .map_err(|_| Error::Timeout("Gateway proof delivery"))?
    }

    async fn cleanup(&mut self, proof: &Proof) -> Result<()> {
        if proof.method == Challenge::Dns01 {
            self.writer.check().await?;
            proof
                .update_dns(
                    self.writer.controller.policy.acme.dns_hook.as_deref(),
                    DnsAction::Cleanup,
                )
                .await?;
        }
        Ok(())
    }
}

impl Writer<'_> {
    pub(super) async fn reconcile(&self, id: &str) -> Result<()> {
        let ctrl = self.controller;
        let binding = self.binding;
        let key = Key::state(
            &ctrl.policy,
            &ctrl.election.namespace,
            id,
            &binding.gateway_uid,
        );
        let serving = Key::serving(&ctrl.policy, id, &binding.gateway_uid);
        let (previous, live) =
            tokio::try_join!(key.read(&ctrl.client), serving.read(&ctrl.client))?;
        let Journal {
            mut state,
            published,
        } = match previous.as_ref() {
            Some(secret) => key.decode(secret)?,
            None if live.is_none() => Journal {
                state: Managed::new(binding.intent.clone()),
                published: None,
            },
            None => return Err(Error::Missing("Gateway operation record")),
        };
        self.check().await?;
        let mut job = Job {
            writer: self,
            key,
            previous,
            published,
        };
        let before = state.clone();
        state.fence(before.epoch)?;
        for proof in before.proofs.values() {
            job.cleanup(proof).await?;
            state.proofs.remove(&proof.id);
        }
        state.reconcile(binding.intent.clone())?;
        if state.due(now()) {
            self.authorize_write(id, live.is_some()).await?;
            job.issue(&mut state).await?;
        } else if state != before {
            job.checkpoint(&state).await?;
        }
        if state.serving().is_some() {
            job.deliver(&mut state, &serving, live.as_ref()).await?;
        }
        Ok(())
    }
}

impl Job<'_> {
    async fn issue(&mut self, state: &mut Managed<SecretText>) -> Result<()> {
        let clock = now();
        let options = IssueOptions::default();
        let ttl = u32::try_from(options.timeout.as_secs())
            .unwrap_or(u32::MAX)
            .saturating_add(180);
        let epoch = state.claim(
            &fingerprint(self.writer.controller.election.holder_identity.as_bytes()),
            clock,
            ttl,
        )?;
        let refresh = state.refresh_due(clock);
        if !refresh && state.pending.is_none() {
            let algorithm = state.intent.plan.identity.algorithm;
            let pem = tokio::task::spawn_blocking(move || algorithm.private_key_pem())
                .await
                .map_err(host_error)??;
            state.prepare(epoch, SecretText::new(pem.to_string()), clock)?;
        }
        self.checkpoint(state).await?;
        let key = state
            .pending
            .as_ref()
            .map(|p| Zeroizing::new(p.key.expose_secret().to_owned()));
        let create = state.serving().is_none() && state.order_url().is_none();
        let result = async {
            if state.intent.plan.source == Source::Private {
                let issuer = self.writer.private_issuer(create).await?;
                state.issue_private(
                    epoch,
                    &issuer,
                    key.ok_or(Error::Conflict)?,
                    OffsetDateTime::now_utc(),
                )?;
                return self.checkpoint(state).await;
            }
            let (issuer, roots) = self.writer.public_issuer(options, create).await?;
            if refresh {
                let chain = Chain::from_pem(&state.serving().ok_or(Error::Conflict)?.chain_pem)?;
                let (renew_at, ari_at) = issuer.schedule(&chain).await?;
                state.reschedule(epoch, now(), renew_at, ari_at)?;
                return self.checkpoint(state).await;
            }
            issuer
                .drive(state, epoch, self, key.ok_or(Error::Conflict)?, &roots)
                .await
        }
        .await;
        if let Err(err) = &result
            && state.check(epoch, now()).is_ok()
        {
            state.failed(epoch, now(), &err.to_string(), None)?;
            self.checkpoint(state).await?;
        }
        result
    }

    async fn deliver(
        &mut self,
        state: &mut Managed<SecretText>,
        serving: &Key,
        previous: Option<&Secret>,
    ) -> Result<()> {
        let ctrl = self.writer.controller;
        let material = state.serving().ok_or(Error::Conflict)?;
        let mut desired = serving.certificate(material);
        if state.intent.plan.source == Source::Private {
            let issuer = self.writer.private_issuer(false).await?;
            desired
                .data
                .insert("ca.crt".into(), BASE64.encode(issuer.root_pem()));
        }
        self.writer.check().await?;
        let saved = serving.put(&ctrl.client, previous, desired).await?;
        let version = Version::read(&saved)?;
        let changed = self.published.as_ref() != Some(&version);
        if self.writer.observed != Some(&version)
            || (!changed && state.pending_targets().next().is_none())
        {
            return Ok(());
        }
        let live = serving.read(&ctrl.client).await?.ok_or(Error::Conflict)?;
        if version != Version::read(&live)? || saved.data != live.data {
            return Err(Error::Conflict);
        }
        let provider = pqc_priority_provider();
        let certified = Chain::from_pem(&material.chain_pem)?
            .certified_key(material.key.expose_secret(), &provider)?;
        let info = material.version.info.clone();
        let operation = material.version.operation.clone();
        let probe = ServingProbe::new(provider, &certified, info)?;
        let binding = self.writer.binding;
        let names = std::slice::from_ref(&binding.host);
        let targets = binding
            .replicas
            .iter()
            .filter(|(target, _)| changed || !state.observations.contains_key(*target))
            .map(|(target, addr)| (target.clone(), *addr))
            .collect::<Vec<_>>();
        let observed = stream::iter(targets)
            .map(|(target, addr)| {
                let listeners = ServingListeners {
                    https: vec![SocketAddr::new(addr, binding.https_port)],
                    ..ServingListeners::default()
                };
                let probe = &probe;
                async move { (target, probe.verify(&listeners, names).await) }
            })
            .buffer_unordered(16)
            .collect::<Vec<_>>()
            .await;
        let mut failed = None;
        for (target, result) in observed {
            match result {
                Ok(endpoint) => state.observe(
                    Observation {
                        target,
                        operation: operation.clone(),
                        deployment: state.deployment,
                        fingerprint: probe.info().fingerprint.clone(),
                        protocol: endpoint.protocol.into(),
                        listener: endpoint.listener.to_string(),
                    },
                    now(),
                )?,
                Err(error) => failed = Some(error),
            }
        }
        if failed.is_none() {
            self.published = Some(version);
        }
        self.checkpoint(state).await?;
        failed.map_or(Ok(()), Err)
    }
}
