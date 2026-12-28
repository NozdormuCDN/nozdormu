use crate::{CtrlConfig, CtrlError};
use nozdormu_ctrl_api::ApiTls;
#[cfg(feature = "embedded-dns")]
use nozdormu_ctrl_hub::embedded_dns::HotReloadableCertResolver;
use nozdormu_ctrl_hub::{HubTls, WatchHub};
use nozdormu_ctrl_pki::{ClusterCa, ServerIdentity, Service, ServiceVersion};
use nozdormu_proto::SecretText;
use std::{collections::BTreeSet, net::SocketAddr, path::PathBuf, sync::Arc, time::Duration};
use tokio::{fs, task::JoinSet, time};
use tracing::{info, warn};

enum Source {
    Files {
        chain: PathBuf,
        key: PathBuf,
    },
    Managed {
        service: Service,
        names: BTreeSet<String>,
    },
}

impl Source {
    fn new(
        service: Service,
        chain: Option<&PathBuf>,
        key: Option<&PathBuf>,
        names: &[String],
        addresses: impl IntoIterator<Item = SocketAddr>,
    ) -> Result<Self, CtrlError> {
        if chain.is_some() != key.is_some() {
            return Err(CtrlError::Config(format!(
                "{service:?} requires both certificate and key paths"
            )));
        }
        if let (Some(chain), Some(key)) = (chain, key) {
            return Ok(Self::Files {
                chain: chain.clone(),
                key: key.clone(),
            });
        }
        let mut sans = BTreeSet::from([
            "localhost".to_owned(),
            "::1".to_owned(),
            "127.0.0.1".to_owned(),
        ]);
        sans.extend(
            addresses
                .into_iter()
                .map(|a| a.ip())
                .filter(|ip| !ip.is_unspecified())
                .map(|ip| ip.to_string()),
        );
        sans.extend(names.iter().cloned());
        let names = zilliax::Identity::server(sans)
            .map_err(|err| CtrlError::Config(format!("{service:?} SANs: {err}")))?
            .names;
        Ok(Self::Managed { service, names })
    }

    async fn resolve(&self, ca: &ClusterCa) -> Result<ServerIdentity, CtrlError> {
        match self {
            Self::Files { chain, key } => Ok(ServerIdentity::from_pem(
                fs::read_to_string(chain).await?,
                SecretText::new(fs::read_to_string(key).await?),
            )),
            Self::Managed { service, names } => Ok(ca.service(*service, names).await?),
        }
    }
}

pub(crate) struct Sources {
    enrollment: Source,
    stream: Source,
    api: Option<Source>,
    #[cfg(feature = "embedded-dns")]
    resolver: Option<(Source, bool)>,
}

impl Sources {
    pub(crate) fn compile(cfg: &CtrlConfig) -> Result<Self, CtrlError> {
        let hub = &cfg.hub;
        let enrollment = Source::new(
            Service::Enrollment,
            hub.tls_cert_path.as_ref(),
            hub.tls_key_path.as_ref(),
            &hub.tls_sans,
            [hub.enroll_addr],
        )?;
        let (chain, key) = match (&hub.mtls_cert_path, &hub.mtls_key_path) {
            (None, None) => (&hub.tls_cert_path, &hub.tls_key_path),
            pair => pair,
        };
        let stream = Source::new(
            Service::WatchHub,
            chain.as_ref(),
            key.as_ref(),
            &hub.tls_sans,
            [hub.mtls_addr],
        )?;
        let api = &cfg.api;
        let api =
            match (&api.tls_cert_path, &api.tls_key_path, &api.tls_sans) {
                (None, None, None) => None,
                (None, None, Some(names)) => Some(Source::new(
                    Service::Api,
                    None,
                    None,
                    names,
                    [api.listen_addr],
                )?),
                (Some(chain), Some(key), None) => Some(Source::Files {
                    chain: chain.clone(),
                    key: key.clone(),
                }),
                _ => return Err(CtrlError::Config(
                    "set api.tls_sans or a complete api.tls_cert_path and api.tls_key_path pair"
                        .to_owned(),
                )),
            };
        #[cfg(feature = "embedded-dns")]
        let resolver = match cfg.embedded_dns.as_ref() {
            Some(dns)
                if dns.enabled
                    && dns.tls_acme_tenant.is_none()
                    && dns.tls_cert_path.is_none()
                    && (!dns.dot_addrs.is_empty() || !dns.doh_addrs.is_empty()) =>
            {
                Some((
                    Source::new(
                        Service::Resolver,
                        None,
                        None,
                        &dns.tls_sans,
                        dns.dot_addrs.iter().chain(&dns.doh_addrs).copied(),
                    )?,
                    dns.pqc_strict,
                ))
            }
            _ => None,
        };
        Ok(Self {
            enrollment,
            stream,
            api,
            #[cfg(feature = "embedded-dns")]
            resolver,
        })
    }
}

struct Binding {
    source: Source,
    identity: ServerIdentity,
}

impl Binding {
    async fn load(source: Source, ca: &ClusterCa) -> Result<Self, CtrlError> {
        Ok(Self {
            identity: source.resolve(ca).await?,
            source,
        })
    }

    async fn candidate(
        &self,
        ca: &ClusterCa,
        changed: bool,
    ) -> Result<Option<ServerIdentity>, CtrlError> {
        if !changed && matches!(self.source, Source::Managed { .. }) {
            return Ok(None);
        }
        let next = self.source.resolve(ca).await?;
        Ok((next != self.identity).then_some(next))
    }
}

pub(crate) struct Services {
    version: ServiceVersion,
    enrollment: Binding,
    stream: Binding,
    api: Option<Binding>,
    #[cfg(feature = "embedded-dns")]
    resolver: Option<(Binding, Arc<HotReloadableCertResolver>)>,
}

impl Services {
    pub(crate) async fn load(cfg: &CtrlConfig, ca: &ClusterCa) -> Result<Self, CtrlError> {
        let version = ca.service_version().await?;
        let sources = Sources::compile(cfg)?;
        let enrollment = Binding::load(sources.enrollment, ca).await?;
        let stream = Binding::load(sources.stream, ca).await?;
        let api = match sources.api {
            Some(source) => Some(Binding::load(source, ca).await?),
            None => None,
        };
        #[cfg(feature = "embedded-dns")]
        let resolver = match sources.resolver {
            Some((source, strict)) => {
                let binding = Binding::load(source, ca).await?;
                let tls = Arc::new(HotReloadableCertResolver::pending(strict));
                install_dns(&tls, &binding.identity)?;
                Some((binding, tls))
            }
            None => None,
        };
        Ok(Self {
            version,
            enrollment,
            stream,
            api,
            #[cfg(feature = "embedded-dns")]
            resolver,
        })
    }

    #[cfg(feature = "embedded-dns")]
    pub(crate) fn resolver(&self) -> Option<Arc<HotReloadableCertResolver>> {
        self.resolver.as_ref().map(|(_, tls)| tls.clone())
    }

    pub(crate) fn enrollment(&self) -> ServerIdentity {
        self.enrollment.identity.clone()
    }

    pub(crate) fn stream(&self) -> ServerIdentity {
        self.stream.identity.clone()
    }

    pub(crate) fn api(&self) -> Option<ServerIdentity> {
        self.api.as_ref().map(|v| v.identity.clone())
    }

    pub(crate) fn watch(
        mut self,
        hub: WatchHub,
        listeners: HubTls,
        api: Option<ApiTls>,
        tasks: &mut JoinSet<()>,
    ) {
        tasks.spawn(async move {
            let mut tick = time::interval(Duration::from_secs(2));
            tick.set_missed_tick_behavior(time::MissedTickBehavior::Skip);
            loop {
                tick.tick().await;
                if let Err(err) = self.refresh(&hub, &listeners, api.as_ref()).await {
                    warn!(error = %err, "service TLS reconciliation failed");
                }
            }
        });
    }

    async fn refresh(
        &mut self,
        hub: &WatchHub,
        listeners: &HubTls,
        api: Option<&ApiTls>,
    ) -> Result<(), CtrlError> {
        let current = hub.cluster_ca();
        let changed = self.version.changed(hub.store().as_ref()).await?;
        let mut version = None;
        let ca = if changed {
            let next = ClusterCa::load_or_init(
                hub.store().clone(),
                hub.cipher().clone(),
                current.config().clone(),
            )
            .await?;
            version = Some(next.service_version().await?);
            Arc::new(next)
        } else {
            current
        };
        if let (Some(binding), Some(api)) = (&mut self.api, api) {
            match binding.candidate(&ca, changed).await {
                Ok(Some(next)) => match api.reload(&next) {
                    Ok(()) => {
                        binding.identity = next;
                        info!("API TLS identity reloaded");
                    }
                    Err(err) => warn!(error = %err, "API TLS update rejected"),
                },
                Err(err) if matches!(binding.source, Source::Files { .. }) => {
                    warn!(error = %err, "API TLS file read failed");
                }
                Err(err) => return Err(err),
                Ok(None) => {}
            }
        }
        #[cfg(feature = "embedded-dns")]
        if let Some((binding, tls)) = &mut self.resolver
            && let Some(next) = binding.candidate(&ca, changed).await?
        {
            install_dns(tls, &next)?;
            binding.identity = next;
            info!("encrypted DNS identity reloaded");
        }
        let enrollment = self.enrollment.candidate(&ca, changed).await?;
        let stream = self.stream.candidate(&ca, changed).await?;
        if changed || enrollment.is_some() || stream.is_some() {
            listeners.reload(
                ca,
                enrollment.as_ref().unwrap_or(&self.enrollment.identity),
                stream.as_ref().unwrap_or(&self.stream.identity),
            )?;
            if let Some(next) = enrollment {
                self.enrollment.identity = next;
            }
            if let Some(next) = stream {
                self.stream.identity = next;
            }
            if let Some(version) = version {
                self.version = version;
            }
            info!("WatchHub credentials and trust reloaded");
        }
        Ok(())
    }
}

#[cfg(feature = "embedded-dns")]
fn install_dns(
    tls: &HotReloadableCertResolver,
    identity: &ServerIdentity,
) -> Result<(), CtrlError> {
    tls.reload_pem(&identity.cert_chain_pem, identity.key_pem.expose_secret())
        .map_err(|err| CtrlError::Config(format!("embedded DNS TLS: {err}")))
}
