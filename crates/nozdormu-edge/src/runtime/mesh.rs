use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use nozdormu_edge_agent::{AgentConfig, AgentStatus, EdgeMeshAgentBridge, MetricsRegistry};
use nozdormu_edge_proxy::ProxyPipeline;
use nozdormu_edge_upstream::{MeshTerminalL7Handler, UpstreamPoolManager};
use nozdormu_mesh_te::{
    MeshEngineState, MeshProbeHandle, MeshQuicRelay, MeshRelayTlsConfig, OriginLegEdgeV1,
    spawn_mesh_probe_runtime,
};
use nozdormu_proto::{MeshNodeTelemetryDto, MeshRosterPayloadV1};
use tokio::sync::Notify;
use tokio::task::JoinSet;
use zeroize::Zeroizing;
use zilliax::Credentials;

use crate::config::MeshConfig;
use crate::error::EdgeError;

pub(super) struct MeshRuntimeBundle {
    pub(super) engine: Arc<MeshEngineState>,
    probe: Option<MeshProbeHandle>,
    pub(super) relay: Option<MeshQuicRelay>,
    pub(super) bridge: Arc<dyn EdgeMeshAgentBridge>,
    tasks: JoinSet<()>,
}

impl Drop for MeshRuntimeBundle {
    fn drop(&mut self) {
        self.tasks.abort_all();
        if let Some(relay) = &self.relay {
            relay.close();
        }
    }
}

impl MeshRuntimeBundle {
    pub(super) async fn shutdown(mut self) {
        self.tasks.shutdown().await;
        if let Some(relay) = self.relay.take() {
            relay.shutdown().await;
        }
        if let Some(probe) = self.probe.take() {
            probe.shutdown().await;
        }
    }
}

struct RuntimeMeshBridge {
    engine: Arc<MeshEngineState>,
    relay: Option<MeshQuicRelay>,
    probe_addr: SocketAddr,
    relay_addr: Option<SocketAddr>,
    rotate: Arc<Notify>,
}

impl EdgeMeshAgentBridge for RuntimeMeshBridge {
    fn apply_roster(&self, roster: MeshRosterPayloadV1) {
        let Ok(secret) = roster.cluster_secret.as_slice().try_into() else {
            tracing::warn!("invalid mesh roster secret");
            return;
        };
        if let Err(err) = self.engine.apply_roster(
            Some(secret),
            &roster.peers,
            roster.mode,
            roster.max_relay_hops,
        ) {
            tracing::warn!(error = %err, "failed to apply MeshRosterV1");
        }
    }

    fn identity_changed(&self) {
        self.rotate.notify_one();
    }

    fn build_telemetry(&self) -> Option<MeshNodeTelemetryDto> {
        let mut report = self.engine.build_telemetry_report(now_unix_ms());
        report.relay_fingerprint = self
            .relay
            .as_ref()
            .map(|relay| relay.certificate().fingerprint);
        Some(report)
    }

    fn status_json(&self) -> String {
        let table = self.engine.route_table();
        let report = self.engine.build_telemetry_report(now_unix_ms());
        let active_relays = self.relay.as_ref().map_or(0, MeshQuicRelay::active_relays);
        let loop_rejections = self
            .relay
            .as_ref()
            .map_or(0, MeshQuicRelay::loop_rejections);
        let certificate = self.relay.as_ref().map(MeshQuicRelay::certificate);
        let payload = serde_json::json!({
            "enabled": true,
            "node_id": self.engine.self_node().as_str(),
            "mode": self.engine.mode().as_str(),
            "probe_addr": self.probe_addr.to_string(),
            "relay_addr": self.relay_addr.map(|a| a.to_string()),
            "relay_fingerprint": certificate.as_ref().map(|info|&info.fingerprint),
            "relay_not_after_unix": certificate.as_ref().map(|info|info.not_after),
            "active_peer_links": report.active_peer_links,
            "active_relays": active_relays,
            "active_relay_routes": table.active_relay_count(),
            "simulated_saved_us": table.simulated_saved_us,
            "reroutes_total": self.engine.reroutes_total(),
            "data_liveness_saves_total": self.engine.data_liveness_saves_total(),
            "loop_rejections": loop_rejections,
            "all_egress_isolated": report.all_egress_isolated,
            "pools": report.pools,
        });
        serde_json::to_string(&payload).unwrap_or_else(|_| r#"{"enabled":true}"#.to_owned())
    }
}

#[allow(clippy::too_many_lines)]
pub(super) async fn start_mesh_runtime(
    cfg: &MeshConfig,
    agent: Option<&AgentConfig>,
    pipeline: Arc<ProxyPipeline>,
    upstreams: Arc<UpstreamPoolManager>,
    metrics: Arc<MetricsRegistry>,
    admin_status: Arc<AgentStatus>,
) -> Result<MeshRuntimeBundle, EdgeError> {
    let (node_id, external) = cfg.identity(agent.map(|cfg| cfg.node_id.as_str()))?;
    let secret = parse_mesh_secret(
        cfg.cluster_secret_hex
            .as_ref()
            .map(nozdormu_proto::SecretText::expose_secret),
    )?;
    let engine = Arc::new(MeshEngineState::new(
        node_id.clone(),
        now_unix_ms().max(1),
        secret,
        cfg.mode,
        cfg.max_relay_hops,
    ));
    let upstreams_cb = Arc::clone(&upstreams);
    engine.set_origin_legs_callback(Arc::new(move || {
        upstreams_cb
            .collect_origin_leg_snapshots()
            .into_iter()
            .map(|s| OriginLegEdgeV1 {
                pool_id: s.pool_id,
                healthy: s.healthy,
                ttfb_ewma_us: s.ttfb_ewma_us,
                rev_goodput_kbps: s.rev_goodput_kbps,
                error_rate_bps: s.error_rate_bps,
                windlord_q_ema_u16: s.windlord_q_ema_u16,
            })
            .collect()
    }));

    if !cfg.peers.is_empty() {
        engine.apply_roster(Some(secret), &cfg.peers, cfg.mode, cfg.max_relay_hops)?;
    }
    let probe_bind = cfg
        .probe_bind_addr
        .unwrap_or_else(|| SocketAddr::from(([0, 0, 0, 0], 0)));
    let probe = spawn_mesh_probe_runtime(Arc::clone(&engine), probe_bind).await?;
    let adv_probe = cfg
        .probe_advertise_addr
        .unwrap_or_else(|| probe.local_addr());
    let mut tasks = JoinSet::new();
    let rotate = Arc::new(Notify::new());
    let bind = |tls: &MeshRelayTlsConfig| {
        MeshQuicRelay::bind(
            cfg.relay_bind_addr
                .unwrap_or_else(|| SocketAddr::from(([0, 0, 0, 0], 0))),
            node_id,
            engine.clone(),
            upstreams.clone(),
            tls,
        )
    };
    let relay = if let Some(tls) = external {
        let relay = bind(&tls)?;
        if cfg.ca_path.is_some() || cfg.cert_path.is_some() || cfg.key_path.is_some() {
            tasks.spawn(watch_files(cfg.clone(), relay.clone(), tls));
        }
        Some(relay)
    } else if let Some(agent) = agent {
        let current = agent.node_client().mesh_identity().await?;
        let relay = bind(&peer_tls(&current, cfg.pqc_strict))?;
        tasks.spawn(renew_peer(
            agent.clone(),
            relay.clone(),
            cfg.pqc_strict,
            current.renew_at,
            rotate.clone(),
        ));
        Some(relay)
    } else {
        None
    };
    if let Some(relay) = &relay {
        let terminal: Arc<dyn MeshTerminalL7Handler> = pipeline;
        relay.set_terminal_l7_handler(Some(terminal));
        upstreams.set_mesh_relay(Some(Arc::new(relay.clone())));
    }
    let adv_relay = relay
        .as_ref()
        .map(|r| cfg.relay_advertise_addr.unwrap_or_else(|| r.local_addr()));

    engine.set_advertised_info(
        Some(adv_probe.to_string()),
        adv_relay.map(|a| a.to_string()),
        cfg.region.clone(),
    );
    let bridge_impl = Arc::new(RuntimeMeshBridge {
        engine: Arc::clone(&engine),
        relay: relay.clone(),
        probe_addr: adv_probe,
        relay_addr: adv_relay,
        rotate,
    });
    let status_bridge = Arc::clone(&bridge_impl);
    *admin_status.mesh_status_fn.lock() = Some(Arc::new(move || status_bridge.status_json()));

    let m_engine = Arc::clone(&engine);
    let m_relay = relay.clone();
    tasks.spawn(async move {
        let mut tick = tokio::time::interval(Duration::from_millis(250));
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            tick.tick().await;
            let active = m_relay.as_ref().map_or(0, MeshQuicRelay::active_relays);
            let table = m_engine.route_table();
            metrics.mesh_active_relays.store(active, Ordering::Relaxed);
            metrics
                .mesh_reroutes_total
                .store(m_engine.reroutes_total(), Ordering::Relaxed);
            metrics
                .mesh_owd_shift_us
                .store(table.simulated_saved_us, Ordering::Relaxed);
            metrics
                .mesh_data_liveness_saves_total
                .store(m_engine.data_liveness_saves_total(), Ordering::Relaxed);
        }
    });
    Ok(MeshRuntimeBundle {
        engine,
        probe: Some(probe),
        relay,
        bridge: bridge_impl,
        tasks,
    })
}

fn peer_tls(credentials: &Credentials, pqc_strict: bool) -> MeshRelayTlsConfig {
    MeshRelayTlsConfig {
        ca_pem: credentials.roots.clone(),
        cert_pem: credentials.bundle.chain.pem().to_owned(),
        key_pem: Zeroizing::new(credentials.bundle.key_pem().to_owned()),
        server_name: None,
        pqc_strict,
    }
}

async fn renew_peer(
    agent: AgentConfig,
    relay: MeshQuicRelay,
    pqc_strict: bool,
    mut deadline: i64,
    rotate: Arc<Notify>,
) {
    let mut delay = Duration::from_secs(1);
    loop {
        let until = u64::try_from(deadline)
            .unwrap_or_default()
            .saturating_mul(1000)
            .saturating_sub(now_unix_ms());
        tokio::select! {
            () = rotate.notified() => {},
            () = tokio::time::sleep(Duration::from_millis(until)) => {},
        }
        let result = async {
            let next = agent.node_client().renew_mesh().await?;
            relay.reload_tls(&peer_tls(&next, pqc_strict))?;
            Ok::<_, EdgeError>(next.renew_at)
        }
        .await;
        match result {
            Ok(next) => {
                deadline = next;
                delay = Duration::from_secs(1);
            }
            Err(error) => {
                tracing::warn!(%error, "mesh peer renewal deferred");
                tokio::time::sleep(delay).await;
                delay = (delay * 2).min(Duration::from_secs(60));
                deadline = 0;
            }
        }
    }
}

async fn watch_files(cfg: MeshConfig, relay: MeshQuicRelay, mut current: MeshRelayTlsConfig) {
    loop {
        tokio::time::sleep(Duration::from_secs(1)).await;
        let result = cfg.identity(None).and_then(|(_, candidate)| {
            if let Some(next) = candidate
                && next != current
            {
                relay.reload_tls(&next)?;
                current = next;
            }
            Ok(())
        });
        if let Err(error) = result {
            tracing::warn!(%error, "mesh credential reload deferred");
        }
    }
}

fn parse_mesh_secret(hex_opt: Option<&str>) -> Result<[u8; 32], EdgeError> {
    let Some(raw) = hex_opt.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok([0u8; 32]);
    };
    if raw.len() != 64 || !raw.is_ascii() {
        return Err(EdgeError::Config(
            "mesh.cluster_secret_hex must be exactly 64 hex characters (32 bytes)".to_owned(),
        ));
    }
    let mut out = [0u8; 32];
    for (i, slot) in out.iter_mut().enumerate() {
        let pair = &raw[i * 2..i * 2 + 2];
        *slot = u8::from_str_radix(pair, 16).map_err(|_| {
            EdgeError::Config("invalid hex byte in mesh.cluster_secret_hex".to_owned())
        })?;
    }
    Ok(out)
}

fn now_unix_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}
