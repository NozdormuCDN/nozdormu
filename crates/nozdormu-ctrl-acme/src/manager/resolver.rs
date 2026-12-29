use super::{AcmeError, AcmeManagerConfig};
use nozdormu_ctrl_store::{CertificateLifecycle, sha256_hex};
use url::Url;
use zilliax::{Challenge, Identity, Plan, Slot, Source, hosted::Intent};

#[doc = "Public resolver intent restricted to the controller deployment."]
#[derive(Debug, Clone)]
pub struct ResolverBinding {
    pub(super) intent: Intent,
}

impl AcmeManagerConfig {
    #[doc = "Configure the controller's DNS-01 resolver, independent of Edge sites and keys."]
    #[doc = "# Errors"]
    #[doc = "Rejects invalid tenant IDs, SANs, account algorithms or issuers."]
    pub fn set_resolver(
        &mut self,
        tenant: &str,
        names: &[String],
        directory: Option<&Url>,
    ) -> Result<(), AcmeError> {
        let mut identity = Identity::server(names)?;
        if identity
            .names
            .iter()
            .any(|name| name.parse::<std::net::IpAddr>().is_ok())
        {
            return Err(AcmeError::InvalidInput("DNS-01 requires DNS names".into()));
        }
        identity.algorithm = self
            .default_cert_key_algorithm
            .unwrap_or(self.key_algorithm)
            .try_into()?;
        let id = format!("resolver_{}", &sha256_hex(tenant.as_bytes())[..32]);
        let scope = CertificateLifecycle::RESOLVER;
        let plan = Plan::new(
            Slot::new(tenant, scope, &id)?,
            identity,
            Source::Acme {
                directory: directory.map_or_else(
                    || zilliax::AcmeConfig::default().directory,
                    ToString::to_string,
                ),
            },
            [scope],
        )?;
        self.resolver = Some(ResolverBinding {
            intent: Intent::new(
                plan,
                Challenge::Dns01,
                self.default_account_key_algorithm.try_into()?,
            )?,
        });
        Ok(())
    }
}

#[cfg(feature = "embedded-dns")]
mod delivery {
    use super::{AcmeError, CertificateLifecycle};
    use crate::AcmeManager;
    use lers::core::HttpTransport;
    use nozdormu_ctrl_hub::{EmbeddedDnsHandle, embedded_dns::HotReloadableCertResolver};
    use nozdormu_ctrl_store::SecretAad;
    use nozdormu_proto::CertId;
    use std::{sync::Arc, time::Duration};
    use time::OffsetDateTime;
    use tokio::{
        task::JoinSet,
        time::{self as timer, MissedTickBehavior},
    };
    use tracing::{info, warn};
    use zilliax::{CertificateInfo, Chain, hosted::Observation, probe::ServingListeners};

    struct Observer {
        id: CertId,
        tls: Arc<HotReloadableCertResolver>,
        listeners: ServingListeners,
        installed: Option<(u64, CertificateInfo)>,
    }

    impl Observer {
        fn withdraw(&mut self) {
            if self.installed.take().is_some() {
                self.tls.clear();
            }
        }

        async fn refresh<T: HttpTransport + Clone + 'static>(
            &mut self,
            manager: &AcmeManager<T>,
        ) -> Result<(), AcmeError> {
            let store = manager.hub.store();
            let now = OffsetDateTime::now_utc();
            if self
                .installed
                .as_ref()
                .is_some_and(|(_, info)| info.not_after <= now.unix_timestamp())
            {
                self.withdraw();
            }
            let Some(mut record) = store.get_certificate_lifecycle(&self.id).await? else {
                self.withdraw();
                return Ok(());
            };
            if !record.is_resolver()
                || record.state.withdrawn
                || manager.desired(&record).await?.as_ref() != Some(&record.state.intent)
            {
                self.withdraw();
                return Ok(());
            }
            if self
                .installed
                .as_ref()
                .is_some_and(|(_, info)| record.state.revocations.contains_key(&info.fingerprint))
            {
                self.withdraw();
            }
            let Some(leaf) = record.state.serving() else {
                self.withdraw();
                return Ok(());
            };
            let deployment = record.state.deployment;
            if self
                .installed
                .as_ref()
                .is_some_and(|(applied, _)| *applied == deployment)
                && record
                    .state
                    .observations
                    .contains_key(CertificateLifecycle::RESOLVER)
            {
                return Ok(());
            }
            let plan = &record.state.intent.plan;
            let aad = SecretAad::certificate_key(&plan.slot.tenant, &plan.slot.name);
            let key = manager.open_key(aad, &leaf.key)?;
            let chain = Chain::from_pem(leaf.chain_pem.clone())?;
            chain.verify(&plan.identity, &manager.leaf_trust()?, now)?;
            let info = leaf.version.info.clone();
            let endpoint = self
                .tls
                .deploy(&chain, &key, info.clone(), &self.listeners)
                .await
                .map_err(|err| AcmeError::InvalidCertificate(err.to_string()))?;
            self.installed = Some((deployment, info.clone()));
            let target = CertificateLifecycle::RESOLVER;
            if !record.state.observations.contains_key(target) {
                let evidence = Observation {
                    target: target.into(),
                    operation: leaf.version.operation.clone(),
                    deployment,
                    fingerprint: info.fingerprint,
                    protocol: endpoint.protocol.into(),
                    listener: endpoint.listener.to_string(),
                };
                record
                    .state
                    .observe(evidence, OffsetDateTime::now_utc().unix_timestamp())?;
                store.commit_certificate_lifecycle(record).await?;
            }
            info!(certificate=%self.id, deployment, "encrypted DNS identity verified");
            Ok(())
        }
    }

    impl<T: HttpTransport + Clone + 'static> AcmeManager<T> {
        #[doc = "Verify and acknowledge controller-only deployments through the running DNS listeners."]
        #[doc = "# Errors"]
        #[doc = "Requires a shared resolver for the configured public identity."]
        pub fn watch_resolver(
            &self,
            server: &EmbeddedDnsHandle,
            tasks: &mut JoinSet<()>,
        ) -> Result<(), AcmeError> {
            let Some(binding) = &self.config.resolver else {
                return Ok(());
            };
            let mut observer = Observer {
                id: CertId::from(binding.intent.plan.slot.name.as_str()),
                tls: server
                    .server_handle()
                    .tls_resolver()
                    .cloned()
                    .ok_or_else(|| {
                        AcmeError::InvalidInput("missing encrypted DNS resolver".into())
                    })?,
                listeners: ServingListeners {
                    https: server.doh_addrs().to_vec(),
                    dot: server.dot_addrs().to_vec(),
                    ..Default::default()
                },
                installed: None,
            };
            let manager = self.clone();
            info!(certificate=%observer.id, "watching public resolver certificate");
            tasks.spawn(async move {
                let mut tick = timer::interval(Duration::from_secs(2));
                tick.set_missed_tick_behavior(MissedTickBehavior::Skip);
                loop {
                    tick.tick().await;
                    if let Err(err) = observer.refresh(&manager).await {
                        warn!(certificate=%observer.id, error = %err, "resolver certificate delivery failed");
                    }
                }
            });
            Ok(())
        }
    }
}
