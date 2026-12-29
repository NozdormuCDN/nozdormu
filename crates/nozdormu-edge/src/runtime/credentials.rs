use std::sync::Arc;
use std::time::Duration;

use nozdormu_edge_upstream::UpstreamPoolManager;
use nozdormu_proto::EdgeUpstreamPoolConfig;
use tokio::{sync::watch, task::JoinHandle};

use crate::config::{EdgeConfig, StandaloneOriginMtlsConfig, load_origin_mtls};

struct OriginFiles {
    source: StandaloneOriginMtlsConfig,
    current: EdgeUpstreamPoolConfig,
    failed: bool,
}

impl OriginFiles {
    fn refresh(&mut self, manager: &UpstreamPoolManager) -> Result<(), crate::error::EdgeError> {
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

impl EdgeConfig {
    pub(crate) fn watch_origin_files(
        &self,
        initial: Vec<EdgeUpstreamPoolConfig>,
        upstreams: &Arc<UpstreamPoolManager>,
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
        if files.is_empty() {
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
                    for item in &mut files {
                        let result = item.refresh(&manager);
                        if let Err(error) = &result
                            && !item.failed
                        {
                            tracing::warn!(pool = %item.current.id, %error, "origin TLS reload deferred");
                        }
                        item.failed = result.is_err();
                    }
                    files
                });
                match scan.await {
                    Ok(updated) => files = updated,
                    Err(error) => {
                        tracing::error!(%error, "origin TLS watcher stopped");
                        return;
                    }
                }
            }
        }))
    }
}
