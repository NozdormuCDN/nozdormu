use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use nozdormu_edge_tls::{SniCertRouter, TlsIngressState};
use nozdormu_edge_upstream::UpstreamPoolManager;
use nozdormu_proto::EdgeUpstreamPoolConfig;
use tokio::{sync::watch, task::JoinHandle};

use crate::config::{
    EdgeConfig, EdgeMode, StandaloneOriginMtlsConfig, TlsConfig, load_origin_mtls,
};
use crate::error::EdgeError;

struct OriginFiles {
    source: StandaloneOriginMtlsConfig,
    current: EdgeUpstreamPoolConfig,
    failed: bool,
}

impl OriginFiles {
    fn refresh(&mut self, manager: &UpstreamPoolManager) -> Result<(), EdgeError> {
        let next = load_origin_mtls(&self.source)?;
        if self.current.origin_mtls.as_ref() != Some(&next) {
            let proposed = EdgeUpstreamPoolConfig {
                origin_mtls: Some(next),
                ..self.current.clone()
            };
            manager.upsert_config(&proposed)?;
            self.current = proposed;
        }
        Ok(())
    }
}

struct ListenerFiles {
    config: TlsConfig,
    paths: Vec<PathBuf>,
    current: Vec<String>,
    standalone: bool,
    failed: bool,
    router: Arc<SniCertRouter>,
}

impl ListenerFiles {
    fn new(config: &EdgeConfig, state: &TlsIngressState) -> Option<Self> {
        let tls = &config.tls;
        let standalone = config.mode == EdgeMode::Standalone;
        let mut paths = Vec::new();
        let mut track = |inline: Option<&str>, path: Option<&PathBuf>| {
            if let Some(path) = path.filter(|_| inline.is_none()) {
                paths.push(path.clone());
            }
        };
        for pair in tls.fallback_pairs() {
            track(pair.cert_pem.as_deref(), pair.cert_path.as_ref());
            track(pair.key_pem.as_deref(), pair.key_path.as_ref());
        }
        if standalone {
            for cert in &tls.certificates {
                track(cert.cert_pem.as_deref(), cert.cert_path.as_ref());
                track(cert.key_pem.as_deref(), cert.key_path.as_ref());
            }
        }
        (!paths.is_empty()).then(|| Self {
            config: TlsConfig {
                fallback_cert: tls.fallback_cert.clone(),
                fallback_certs: tls.fallback_certs.clone(),
                certificates: if standalone {
                    tls.certificates.clone()
                } else {
                    Vec::new()
                },
                ..TlsConfig::default()
            },
            paths,
            current: Vec::new(),
            standalone,
            failed: false,
            router: state.sni_router().clone(),
        })
    }

    fn refresh(&mut self) -> Result<(), EdgeError> {
        let mut next = Vec::with_capacity(self.paths.len());
        for path in &self.paths {
            let bytes = std::fs::read(path).map_err(|source| EdgeError::IoPath {
                path: path.clone(),
                source,
            })?;
            next.push(zilliax::fingerprint(&bytes));
        }
        if self.current != next {
            if self.standalone {
                self.router.reload(self.config.standalone_table()?);
            } else {
                self.router
                    .set_fallback_certs(self.config.fallback_keys()?)?;
            }
            self.current = next;
        }
        Ok(())
    }
}

impl EdgeConfig {
    pub(crate) fn watch_credential_files(
        &self,
        initial: Vec<EdgeUpstreamPoolConfig>,
        upstreams: &Arc<UpstreamPoolManager>,
        state: &TlsIngressState,
        mut shutdown: watch::Receiver<bool>,
    ) -> Option<JoinHandle<()>> {
        let mut files: Vec<_> = self
            .upstreams
            .iter()
            .zip(initial)
            .filter_map(|(cfg, current)| {
                let source = cfg.origin_mtls.as_ref()?;
                (source.client_cert_path.is_some()
                    || source.client_key_path.is_some()
                    || source.ca_path.is_some())
                .then(|| OriginFiles {
                    source: source.clone(),
                    current,
                    failed: false,
                })
            })
            .collect();
        let mut listener = ListenerFiles::new(self, state);
        if files.is_empty() && listener.is_none() {
            return None;
        }
        let upstreams = Arc::clone(upstreams);
        Some(tokio::spawn(async move {
            while tokio::time::timeout(Duration::from_secs(1), shutdown.changed())
                .await
                .is_err()
            {
                let manager = Arc::clone(&upstreams);
                let scan = tokio::task::spawn_blocking(move || {
                    if let Some(identity) = &mut listener {
                        let result = identity.refresh();
                        if let Err(error) = &result
                            && !identity.failed
                        {
                            tracing::warn!(%error, "listener TLS reload deferred");
                        }
                        identity.failed = result.is_err();
                    }
                    for item in &mut files {
                        let result = item.refresh(&manager);
                        if let Err(error) = &result
                            && !item.failed
                        {
                            tracing::warn!(pool = %item.current.id, %error, "origin TLS reload deferred");
                        }
                        item.failed = result.is_err();
                    }
                    (listener, files)
                });
                match scan.await {
                    Ok(updated) => (listener, files) = updated,
                    Err(error) => {
                        tracing::error!(%error, "credential watcher stopped");
                        return;
                    }
                }
            }
        }))
    }
}
