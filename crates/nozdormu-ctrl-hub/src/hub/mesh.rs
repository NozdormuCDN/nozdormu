use std::collections::HashMap;
use std::net::SocketAddr;

use nozdormu_ctrl_store::{now_unix_ms, random_bytes};
use nozdormu_proto::{
    CAP_MESH_GSLB_V1, CtrlToDnsFrame, CtrlToEdgeFrame, MeshExecutionMode, MeshGslbHealthSnapshotV1,
    MeshGslbNodeHealthDto, MeshNodeTelemetryDto, MeshPeerEndpointDto, MeshRosterPayloadV1, NodeId,
    NodeRole, SecretBytes,
};

use super::{HubError, WatchHub};

struct MeshNodeState {
    agent_fingerprint: Option<String>,
    endpoint: Option<MeshPeerEndpointDto>,
    latest_telemetry: Option<MeshNodeTelemetryDto>,
}

pub(super) struct MeshClusterState {
    cluster_secret: [u8; 32],
    generation: u64,
    mode: MeshExecutionMode,
    max_relay_hops: u8,
    nodes: HashMap<NodeId, MeshNodeState>,
}

impl MeshClusterState {
    pub(super) fn new_random() -> Self {
        let mut cluster_secret = [0u8; 32];
        assert!(
            aws_lc_rs::rand::fill(&mut cluster_secret).is_ok(),
            "mesh entropy unavailable"
        );
        Self {
            cluster_secret,
            generation: 1,
            mode: MeshExecutionMode::Enforce,
            max_relay_hops: 2,
            nodes: HashMap::new(),
        }
    }

    fn build_roster(&self) -> MeshRosterPayloadV1 {
        let mut peers: Vec<_> = self
            .nodes
            .values()
            .filter_map(|member| member.endpoint.clone())
            .collect();
        peers.sort_by(|a, b| a.node_id.cmp(&b.node_id));
        MeshRosterPayloadV1 {
            generation: self.generation,
            cluster_secret: SecretBytes::new(self.cluster_secret.to_vec()),
            peers,
            mode: self.mode,
            max_relay_hops: self.max_relay_hops,
        }
    }

    fn build_gslb_snapshot(&self, timestamp_ms: u64) -> MeshGslbHealthSnapshotV1 {
        let mut nodes: Vec<MeshGslbNodeHealthDto> = self
            .nodes
            .values()
            .filter_map(|st| {
                let t = st.latest_telemetry.as_ref()?;
                let relay_rescued = t.pools.iter().any(|p| p.relay_rescued);
                let effective_origin_cost_ms = t
                    .pools
                    .iter()
                    .map(|p| p.effective_cost_ms)
                    .min()
                    .unwrap_or(0);
                Some(MeshGslbNodeHealthDto {
                    node_id: t.node_id.clone(),
                    relay_rescued,
                    all_egress_isolated: t.all_egress_isolated,
                    effective_origin_cost_ms,
                    bottleneck_bw_kbps: t.min_bottleneck_bw_kbps,
                    egress_cong_q16: t.max_egress_cong_q16,
                })
            })
            .collect();
        nodes.sort_by(|a, b| a.node_id.cmp(&b.node_id));
        MeshGslbHealthSnapshotV1 {
            timestamp_ms,
            nodes,
        }
    }
}

impl WatchHub {
    #[doc = "Set the cluster-wide mesh execution mode and queue the latest roster."]
    pub async fn set_mesh_execution_mode(&self, mode: MeshExecutionMode) {
        let mut mesh = self.mesh.write().await;
        if mesh.mode != mode {
            mesh.mode = mode;
            mesh.generation += 1;
        }
        drop(mesh);
        self.push_mesh_rosters().await;
    }

    #[doc = "Set an explicit peer and return the number of updated Edge streams."]
    pub async fn upsert_mesh_peer(&self, peer: MeshPeerEndpointDto) -> usize {
        let mut mesh = self.mesh.write().await;
        mesh.nodes.insert(
            peer.node_id.clone(),
            MeshNodeState {
                endpoint: Some(peer),
                agent_fingerprint: None,
                latest_telemetry: None,
            },
        );
        mesh.generation += 1;
        drop(mesh);
        self.push_mesh_rosters().await
    }

    #[doc = "Read the current mesh membership and relay identities."]
    pub async fn current_mesh_roster(&self) -> MeshRosterPayloadV1 {
        self.mesh.read().await.build_roster()
    }

    pub(super) async fn push_mesh_rosters(&self) -> usize {
        let mesh = self.mesh.read().await;
        let mut frame = None;
        let mut count = 0;
        for session in self.sessions.write().await.values_mut() {
            if let Some(generation) = &mut session.mesh_generation
                && *generation < mesh.generation
                && let Ok(permit) = session.tx.try_reserve()
            {
                let roster =
                    frame.get_or_insert_with(|| CtrlToEdgeFrame::MeshRosterV1(mesh.build_roster()));
                permit.send(roster.clone());
                *generation = mesh.generation;
                count += 1;
            }
        }
        count
    }

    pub(super) async fn reconcile_mesh_members(
        &self,
        changed: Option<&NodeId>,
    ) -> Result<(), HubError> {
        let mut stale: HashMap<_, _> = self
            .mesh
            .read()
            .await
            .nodes
            .iter()
            .filter(|(id, _)| changed.is_none_or(|node| node == *id))
            .filter_map(|(id, entry)| Some((id.clone(), entry.agent_fingerprint.clone()?)))
            .collect();
        if stale.is_empty() {
            return Ok(());
        }
        let registered = if let Some(id) = changed {
            self.store.get_node(id).await?.into_iter().collect()
        } else {
            self.store.list_nodes().await?
        };
        let now = now_unix_ms() / 1000;
        for node in registered {
            if node.role == NodeRole::Edge
                && !node.certificate_revoked
                && node
                    .cert_not_after_unix
                    .and_then(|v| u64::try_from(v).ok())
                    .is_some_and(|end| end > now)
                && stale.get(&node.node_id) == node.certificate_fingerprint.as_ref()
            {
                stale.remove(&node.node_id);
            }
        }
        if stale.is_empty() {
            return Ok(());
        }
        let secret = random_bytes()?;
        let snapshot = {
            let mut mesh = self.mesh.write().await;
            let mut sessions = self.sessions.write().await;
            let count = mesh.nodes.len();
            for (id, agent_fingerprint) in stale {
                if let Some(session) = sessions.get_mut(&id)
                    && session.agent_fingerprint.as_ref() == Some(&agent_fingerprint)
                {
                    session.mesh_generation = None;
                }
                if mesh
                    .nodes
                    .get(&id)
                    .and_then(|entry| entry.agent_fingerprint.as_ref())
                    == Some(&agent_fingerprint)
                {
                    mesh.nodes.remove(&id);
                }
            }
            if count == mesh.nodes.len() {
                return Ok(());
            }
            mesh.cluster_secret = secret;
            mesh.generation += 1;
            mesh.build_gslb_snapshot(now_unix_ms())
        };
        self.push_mesh_rosters().await;
        self.publish_mesh_health(snapshot).await;
        Ok(())
    }

    pub(super) async fn handle_mesh_telemetry_report(
        &self,
        authenticated_node: &NodeId,
        session_id: u64,
        report: MeshNodeTelemetryDto,
    ) -> Result<(), HubError> {
        if &report.node_id != authenticated_node
            || report.relay_addr.is_some() != report.relay_fingerprint.is_some()
            || report
                .relay_fingerprint
                .as_deref()
                .is_some_and(|fp| !nozdormu_proto::mesh::valid_relay_fingerprint(fp))
            || [&report.relay_addr, &report.probe_addr]
                .into_iter()
                .flatten()
                .any(|addr| addr.parse::<SocketAddr>().is_err())
        {
            return Err(HubError::InvalidNode(report.node_id));
        }
        let (changed, snapshot) = {
            let mut mesh = self.mesh.write().await;
            let agent_fingerprint = self
                .sessions
                .read()
                .await
                .get(authenticated_node)
                .filter(|session| {
                    session.session_id == session_id && session.mesh_generation.is_some()
                })
                .and_then(|session| session.agent_fingerprint.clone())
                .ok_or_else(|| HubError::InvalidNode(authenticated_node.clone()))?;
            let previous = mesh
                .nodes
                .get(authenticated_node)
                .and_then(|entry| entry.endpoint.as_ref());
            let endpoint = report
                .probe_addr
                .clone()
                .zip(report.relay_addr.clone())
                .map(|(probe_addr, relay_addr)| MeshPeerEndpointDto {
                    node_id: authenticated_node.clone(),
                    probe_addr,
                    relay_addr,
                    relay_fingerprint: report.relay_fingerprint.clone(),
                    region: report.region.clone(),
                    can_relay: previous.is_none_or(|entry| entry.can_relay),
                });
            let changed = previous != endpoint.as_ref();
            mesh.nodes.insert(
                authenticated_node.clone(),
                MeshNodeState {
                    agent_fingerprint: Some(agent_fingerprint),
                    endpoint,
                    latest_telemetry: Some(report),
                },
            );
            if changed {
                mesh.generation += 1;
            }
            (changed, mesh.build_gslb_snapshot(now_unix_ms()))
        };
        if changed {
            self.push_mesh_rosters().await;
        }
        self.publish_mesh_health(snapshot).await;
        Ok(())
    }

    async fn publish_mesh_health(&self, gslb_snap: MeshGslbHealthSnapshotV1) {
        for sink in self.snapshot_dns_sinks().await {
            sink.apply_mesh_gslb_health(gslb_snap.clone());
        }
        let frame = CtrlToDnsFrame::MeshGslbHealthV1(gslb_snap);
        for session in self.dns_sessions.read().await.values() {
            if session.capabilities.iter().any(|c| c == CAP_MESH_GSLB_V1) {
                let _ = session.tx.try_send(frame.clone());
            }
        }
    }
}
