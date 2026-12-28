//! Unified [`GatewayApplier`] applying immutable [`GatewaySnapshot`] and fast [`EndpointDelta`]
//! events atomically across L4/L7 routing, lazy subsystems (WAF, L1/L2 `NVMe` Cache, Shield,
//! Auto-TLS), TLS certs, and readiness gauges.

use std::collections::HashSet;
use std::sync::Arc;
use std::sync::atomic::Ordering;

use nozdormu_edge_acme::AutoTlsSubsystem;
use nozdormu_edge_agent::AgentStatus;
use nozdormu_edge_cache::CacheSubsystem;
use nozdormu_edge_proxy::ProxyPipeline;
use nozdormu_edge_tls::TlsIngressState;
use nozdormu_edge_upstream::UpstreamPoolManager;
use nozdormu_edge_waf::WafSubsystem;
use nozdormu_gateway_ir::{
    EndpointDelta, GatewaySnapshot, ListenerProtocol, ListenerSpec, ProviderEvent,
};
use nozdormu_gateway_l4::ListenerManager;
use rustls::sign::CertifiedKey;

use crate::error::EdgeError;

/// Applies provider events from `file-watch`, `kubernetes`, or V3 `WatchHub` into the live
/// data plane.
pub struct GatewayApplier {
    pipeline: Arc<ProxyPipeline>,
    upstreams: Arc<UpstreamPoolManager>,
    tls_state: Arc<TlsIngressState>,
    cache_subsystem: Arc<CacheSubsystem>,
    waf_subsystem: Arc<WafSubsystem>,
    listener_manager: Arc<ListenerManager>,
    auto_tls: Arc<AutoTlsSubsystem>,
    admin_status: Arc<AgentStatus>,
    fallback_certs: Vec<Arc<CertifiedKey>>,
    cache_l2_dir: Option<std::path::PathBuf>,
    static_h3_listeners: Vec<ListenerSpec>,
}

impl std::fmt::Debug for GatewayApplier {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GatewayApplier").finish_non_exhaustive()
    }
}

impl GatewayApplier {
    /// Constructs a new [`GatewayApplier`] wired to every live data-plane subsystem.
    #[must_use]
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        pipeline: Arc<ProxyPipeline>,
        upstreams: Arc<UpstreamPoolManager>,
        tls_state: Arc<TlsIngressState>,
        cache_subsystem: Arc<CacheSubsystem>,
        waf_subsystem: Arc<WafSubsystem>,
        listener_manager: Arc<ListenerManager>,
        auto_tls: Arc<AutoTlsSubsystem>,
        admin_status: Arc<AgentStatus>,
        fallback_certs: Vec<Arc<CertifiedKey>>,
        cache_l2_dir: Option<std::path::PathBuf>,
    ) -> Self {
        Self {
            pipeline,
            upstreams,
            tls_state,
            cache_subsystem,
            waf_subsystem,
            listener_manager,
            auto_tls,
            admin_status,
            fallback_certs,
            cache_l2_dir,
            static_h3_listeners: Vec::new(),
        }
    }

    /// Registers static HTTP/3 UDP listeners merged into every reconciled snapshot when the
    /// snapshot does not already declare an `H3` listener on the same port.
    #[must_use]
    pub fn with_static_h3_listeners(mut self, listeners: Vec<ListenerSpec>) -> Self {
        self.static_h3_listeners = listeners;
        self
    }

    /// Dispatches a single [`ProviderEvent`] into the data plane.
    ///
    /// # Errors
    ///
    /// Returns [`EdgeError`] if snapshot reconciliation fails.
    pub async fn apply_event(&self, event: ProviderEvent) -> Result<(), EdgeError> {
        match event {
            ProviderEvent::FullSnapshot(snap) => self.apply_snapshot(*snap).await,
            ProviderEvent::EndpointDelta(delta) => self.apply_endpoint_delta(delta),
            ProviderEvent::Purge(req) => {
                if let Some(cache) = self.cache_subsystem.current() {
                    cache.apply_purge(&req);
                }
                Ok(())
            }
            ProviderEvent::Prefetch(req) => {
                if let Some(cache) = self.cache_subsystem.current() {
                    let _ = cache.enqueue_prefetch(&req);
                }
                Ok(())
            }
        }
    }

    fn merge_static_h3_listeners(&self, listeners: &mut Vec<nozdormu_gateway_ir::ListenerSpec>) {
        // Check against the pre-merge snapshot slice by `(protocol, port, bind_addr)` so
        // dual-stack static H3 entries (`0.0.0.0:443` + `[::]:443`) are both preserved.
        let existing_len = listeners.len();
        for static_h3 in &self.static_h3_listeners {
            if !listeners[..existing_len].iter().any(|l| {
                l.protocol == ListenerProtocol::H3
                    && l.port == static_h3.port
                    && l.bind_addr == static_h3.bind_addr
            }) {
                listeners.push(static_h3.clone());
            }
        }
    }

    /// Atomically applies a full immutable [`GatewaySnapshot`].
    ///
    /// # Errors
    ///
    /// Returns [`EdgeError`] if upstream pool compilation, WAF/Cache/TLS reconciliation, route
    /// compilation, or dynamic listener binding fails.
    pub async fn apply_snapshot(&self, mut snapshot: GatewaySnapshot) -> Result<(), EdgeError> {
        self.auto_tls.preflight(snapshot.auto_tls.as_ref())?;
        snapshot.recompute_all_route_flags();

        // 1. Diff-reconcile upstream pools (preserves warm connections & Draining semantics).
        self.upstreams.reload_gateway_specs(&snapshot.upstreams)?;

        // 2. Reconcile lazy WAF subsystem.
        let want_waf = snapshot.any_waf_active();
        if want_waf {
            self.waf_subsystem
                .reconcile(true, snapshot.waf_profiles.clone())
                .await?;
            if let Some(waf_pool) = self.waf_subsystem.current() {
                snapshot
                    .recompute_all_route_flags_with_waf(|id| waf_pool.is_inbound_only_profile(id));
            }
        }

        // 3. Reconcile lazy Cache subsystem (L1 + L2 NVMe).
        let want_l1 = snapshot.any_cache_l1_active();
        let want_l2 = snapshot.any_cache_l2_active();
        let l2_dir = want_l2.then(|| self.cache_l2_dir.clone()).flatten();
        if want_l1 {
            self.cache_subsystem
                .reconcile(
                    true,
                    want_l2 && l2_dir.is_some(),
                    l2_dir,
                    Some(self.pipeline.prefetch_fetcher()),
                    || {},
                )
                .await?;
        }

        // 4. Hot-reload static TLS certificates while preserving any live Auto-TLS overlay certs.
        let mut cert_table =
            nozdormu_edge_tls::CertRoutingTable::from_bundles(&snapshot.certificates, None)?;
        for fb in &self.fallback_certs {
            cert_table.insert_fallback(Arc::clone(fb));
        }
        self.tls_state.reload_table(cert_table);
        self.auto_tls.reapply_overlay(self.tls_state.sni_router());

        // 5. Publish global features, routes, and self-endpoints atomically.
        self.pipeline.set_global_features(snapshot.features.clone());
        let self_eps: HashSet<String> = snapshot
            .shield_ring
            .as_ref()
            .map(|r| r.self_endpoints.iter().cloned().collect())
            .unwrap_or_default();
        self.pipeline.set_self_endpoints(self_eps);
        self.pipeline
            .reload_gateway_routes_with_listeners(&snapshot.http_routes, &snapshot.listeners)
            .map_err(EdgeError::Config)?;

        // 6. Tear down inactive lazy subsystems AFTER routes no longer reference them.
        if !want_waf {
            self.waf_subsystem.reconcile(false, Vec::new()).await?;
        }
        if !want_l1 {
            self.cache_subsystem
                .reconcile(false, false, None, None, || {})
                .await?;
        } else if !want_l2 {
            self.cache_subsystem
                .reconcile(true, false, None, None, || {})
                .await?;
        }

        // 7. Reconcile dynamic L4/L7 listeners (merging static H3 listeners from edge.toml).
        self.merge_static_h3_listeners(&mut snapshot.listeners);
        let _stats = self.listener_manager.reconcile(&snapshot).await?;

        if snapshot.any_auto_tls_active() {
            if let Some(cfg) = snapshot.auto_tls.as_ref()
                && cfg.local.is_some()
            {
                let (_, listeners) = self.listener_manager.http_endpoints().await;
                self.auto_tls
                    .reconcile_fs(
                        Some(cfg),
                        snapshot.features.auto_tls,
                        Arc::clone(&self.tls_state),
                        listeners,
                    )
                    .await?;
            }
        } else {
            self.auto_tls.deactivate().await;
        }

        // 9. Update readiness & feature gauges.
        self.pipeline.refresh_feature_flags();
        self.admin_status
            .feature_waf_active
            .store(self.waf_subsystem.is_active(), Ordering::Release);
        self.admin_status
            .feature_cache_l1_active
            .store(self.cache_subsystem.is_active(), Ordering::Release);
        self.admin_status
            .feature_cache_l2_active
            .store(self.cache_subsystem.is_l2_attached(), Ordering::Release);
        self.admin_status
            .feature_shield_active
            .store(self.pipeline.is_shield_enabled(), Ordering::Release);
        self.admin_status
            .feature_auto_tls_active
            .store(self.auto_tls.is_active(), Ordering::Release);
        self.admin_status
            .initial_sync_complete
            .store(true, Ordering::Release);
        self.admin_status
            .data_plane_ready
            .store(true, Ordering::Release);

        Ok(())
    }

    /// Returns the deadline at which an inactive WAF profile pool grace window expires.
    #[must_use]
    pub fn next_waf_reclaim_deadline(&self) -> Option<std::time::Instant> {
        self.waf_subsystem.next_grace_deadline()
    }

    /// Reclaims the compiled WAF profile pool if its grace window has elapsed, refreshing route
    /// feature flags and Prometheus feature gauges.
    pub async fn reclaim_expired_waf(&self) -> bool {
        if !self.waf_subsystem.reclaim_if_grace_expired().await {
            return false;
        }
        self.pipeline.refresh_feature_flags();
        self.admin_status
            .feature_waf_active
            .store(self.waf_subsystem.is_active(), Ordering::Release);
        tracing::info!("WAF grace period expired; released compiled WAF profile pool");
        true
    }

    /// Applies a lightweight [`EndpointDelta`] without rebuilding routes, WAF, or TLS certs.
    ///
    /// # Errors
    ///
    /// Returns [`EdgeError::Upstream`] if any new endpoint address is invalid.
    pub fn apply_endpoint_delta(&self, delta: EndpointDelta) -> Result<(), EdgeError> {
        match delta {
            EndpointDelta::UpsertPoolEndpoints { pool_id, endpoints } => {
                let _ = self
                    .upstreams
                    .reconcile_pool_endpoints(&pool_id, &endpoints)?;
            }
            EndpointDelta::RemovePool(pool_id) => {
                self.upstreams.remove_pool(&pool_id);
            }
            EndpointDelta::UpdateSelfEndpoints(eps) => {
                self.pipeline.set_self_endpoints(eps.into_iter().collect());
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use nozdormu_edge_acme::AutoTlsSubsystem;
    use nozdormu_edge_cache::{CacheConfig, CacheSubsystem};
    use nozdormu_edge_tls::SniCertRouter;
    use nozdormu_edge_waf::compute_bundle_sha256;
    use nozdormu_proto::{WafProfileConfig, WafProfileId};

    use super::*;

    #[tokio::test]
    async fn reclaim_expired_waf_clears_admin_status_gauge() {
        let upstreams = Arc::new(UpstreamPoolManager::new());
        let tls_state = Arc::new(TlsIngressState::new(Arc::new(SniCertRouter::new())).unwrap());
        let cache_subsystem = Arc::new(CacheSubsystem::dormant(CacheConfig::default()));
        let waf_subsystem = Arc::new(WafSubsystem::dormant_with_grace(Duration::from_millis(30)));
        let auto_tls = Arc::new(AutoTlsSubsystem::dormant());
        let pipeline = Arc::new(
            ProxyPipeline::new(Arc::clone(&upstreams), tls_state.http01_responder().clone())
                .with_cache_subsystem(Arc::clone(&cache_subsystem))
                .with_waf_subsystem(Arc::clone(&waf_subsystem)),
        );
        let listener_manager = Arc::new(ListenerManager::new(
            Arc::clone(&pipeline),
            Arc::clone(&tls_state),
            Arc::clone(&upstreams),
            false,
            1,
            Duration::from_secs(1),
        ));
        let admin_status = Arc::new(AgentStatus::default());
        let applier = GatewayApplier::new(
            pipeline,
            upstreams,
            tls_state,
            cache_subsystem,
            Arc::clone(&waf_subsystem),
            listener_manager,
            auto_tls,
            Arc::clone(&admin_status),
            Vec::new(),
            None,
        );

        let bundle = vec![(
            "/waf.conf".to_owned(),
            b"SecRuleEngine On\nSecResponseBodyAccess Off\n".to_vec(),
        )];
        let profile = WafProfileConfig {
            id: WafProfileId::new("p1"),
            tenant_id: None,
            content_sha256: compute_bundle_sha256(&bundle),
            directives_bundle: bundle,
        };
        waf_subsystem.reconcile(true, vec![profile]).await.unwrap();
        admin_status
            .feature_waf_active
            .store(true, Ordering::Release);

        waf_subsystem.reconcile(false, Vec::new()).await.unwrap();
        let deadline = applier.next_waf_reclaim_deadline().expect("grace deadline");
        tokio::time::sleep_until(tokio::time::Instant::from_std(deadline)).await;

        assert!(applier.reclaim_expired_waf().await);
        assert!(!waf_subsystem.is_active());
        assert!(!admin_status.feature_waf_active.load(Ordering::Acquire));
    }
}
