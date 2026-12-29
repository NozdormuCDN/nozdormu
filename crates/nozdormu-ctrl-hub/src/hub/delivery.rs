use std::collections::HashMap;

use super::{HubError, WatchHub};
use nozdormu_ctrl_store::{DeltaResult, StoreError, now_unix_ms, project_upstream};
use nozdormu_proto::{
    CertId, CertificateBundleDto, CertificateReceiptV1, CtrlToEdgeFrame, EdgeCertificateBundle,
    EdgeClusterSnapshotV2, EdgeConfigDeltaOp, EdgeUpstreamPoolConfig, NodeId, Revision,
    TenantConfig, TenantId, UpstreamPoolId, check_delta_batch_wire_limit,
};
use zilliax::hosted::Observation;

pub(super) struct Distribution {
    pub(super) revision: Revision,
    frame: CtrlToEdgeFrame,
    certificates: HashMap<CertId, CertificateBundleDto>,
    origins: HashMap<UpstreamPoolId, (TenantId, EdgeUpstreamPoolConfig)>,
    grants: HashMap<TenantId, TenantConfig>,
}

impl Distribution {
    fn tenant_for(&self, node: &NodeId, id: &TenantId) -> Option<&TenantConfig> {
        self.grants.get(id).filter(|tenant| {
            tenant.enabled
                && tenant
                    .certificates
                    .as_ref()
                    .and_then(|grant| grant.targets.as_ref())
                    .is_none_or(|targets| targets.contains(node.as_str()))
        })
    }

    fn permits_origin(&self, node: &NodeId, pool: &EdgeUpstreamPoolConfig) -> bool {
        if let Some(nozdormu_proto::EdgeOriginMtls::Managed { certificate, .. }) = &pool.origin_mtls
            && certificate
                .delivery
                .as_ref()
                .is_none_or(|d| !d.targets.contains(node.as_str()))
        {
            return false;
        }
        if pool.origin_mtls.is_none() {
            return true;
        }
        self.origins.get(&pool.id).is_some_and(|(tenant, current)| {
            current == pool && self.tenant_for(node, tenant).is_some()
        })
    }

    fn permits(&self, node: &NodeId, cert: &EdgeCertificateBundle) -> bool {
        let Some(current) = self.certificates.get(&cert.id) else {
            return false;
        };
        let Some(tenant) = self.tenant_for(node, &cert.tenant_id) else {
            return false;
        };
        if current.tenant_id != cert.tenant_id
            || current.delivery != cert.delivery
            || current.chain_pem != cert.chain_pem
            || current.subjects != cert.subjects
            || cert
                .delivery
                .as_ref()
                .is_some_and(|d| !d.targets.contains(node.as_str()))
        {
            return false;
        }
        match &tenant.certificates {
            Some(grant) => cert.subjects.iter().all(|name| grant.allows(name)),
            None => cert.delivery.is_none(),
        }
    }

    pub(super) fn for_session(&self, node: &NodeId, cursor: Revision) -> CtrlToEdgeFrame {
        let mut frame = self.frame.clone();
        match &mut frame {
            CtrlToEdgeFrame::FullSnapshot(snap)
            | CtrlToEdgeFrame::FullSnapshotV2(EdgeClusterSnapshotV2 { snapshot: snap, .. }) => {
                snap.certificates.retain(|cert| self.permits(node, cert));
                snap.upstreams
                    .retain(|pool| self.permits_origin(node, pool));
            }
            CtrlToEdgeFrame::DeltaBatch {
                from_rev, events, ..
            }
            | CtrlToEdgeFrame::DeltaBatchV2 {
                from_rev, events, ..
            } => {
                *from_rev = cursor;
                events.drain(..events.partition_point(|event| event.revision <= cursor));
                for event in events {
                    match &event.op {
                        EdgeConfigDeltaOp::UpsertCert(cert) if !self.permits(node, cert) => {
                            event.op = EdgeConfigDeltaOp::DeleteCert(cert.id.clone());
                        }
                        EdgeConfigDeltaOp::UpsertUpstream(pool)
                            if !self.permits_origin(node, pool) =>
                        {
                            event.op = EdgeConfigDeltaOp::DeleteUpstream(pool.id.clone());
                        }
                        _ => {}
                    }
                }
            }
            _ => {}
        }
        frame
    }
}

impl WatchHub {
    pub(super) async fn distribution(
        &self,
        since: Option<Revision>,
    ) -> Result<Distribution, HubError> {
        let mig = self.store.get_migration_state().await?;
        let mut delta = None;
        if let Some(from_rev) = since
            && let DeltaResult::Deltas(events) =
                self.store.list_events_since(from_rev, &self.cipher).await?
        {
            let to_rev = events.last().map_or(from_rev, |e| e.revision);
            let frame = if mig.migration_committed {
                CtrlToEdgeFrame::DeltaBatchV2 {
                    from_rev,
                    to_rev,
                    events,
                    cache_epoch: mig.cache_epoch,
                    earliest_valid_cache_epoch: mig.earliest_valid_cache_epoch,
                }
            } else {
                CtrlToEdgeFrame::DeltaBatch {
                    from_rev,
                    to_rev,
                    events,
                }
            };
            if check_delta_batch_wire_limit(&frame).is_ok() {
                delta = Some((to_rev, frame));
            }
        }
        let (revision, frame) = if let Some(batch) = delta {
            batch
        } else if mig.migration_committed {
            let v2 = self.store.build_edge_snapshot_v2(&self.cipher).await?;
            (v2.snapshot.revision, CtrlToEdgeFrame::FullSnapshotV2(v2))
        } else {
            let snap = self.store.build_edge_snapshot(&self.cipher).await?;
            (snap.revision, CtrlToEdgeFrame::FullSnapshot(snap))
        };
        let (certs_changed, origins_changed) = match &frame {
            CtrlToEdgeFrame::DeltaBatch { events, .. }
            | CtrlToEdgeFrame::DeltaBatchV2 { events, .. } => {
                let certs = events
                    .iter()
                    .any(|event| matches!(event.op, EdgeConfigDeltaOp::UpsertCert(_)));
                let origins = events.iter().any(|event| {
                    matches!(&event.op, EdgeConfigDeltaOp::UpsertUpstream(pool) if pool.origin_mtls.is_some())
                });
                (certs, origins)
            }
            CtrlToEdgeFrame::FullSnapshot(snap)
            | CtrlToEdgeFrame::FullSnapshotV2(EdgeClusterSnapshotV2 { snapshot: snap, .. }) => (
                !snap.certificates.is_empty(),
                snap.upstreams.iter().any(|p| p.origin_mtls.is_some()),
            ),
            _ => (false, false),
        };
        let mut origins = HashMap::new();
        if origins_changed {
            for pool in self.store.list_upstream_pools(None).await? {
                if pool.origin_mtls.is_some()
                    && let Some(projected) = project_upstream(&pool, &self.cipher)?
                {
                    origins.insert(pool.id, (pool.tenant_id, projected));
                }
            }
        }
        let mut certificates = HashMap::new();
        let mut grants = HashMap::new();
        if certs_changed {
            certificates.extend(
                self.store
                    .list_certificates(None)
                    .await?
                    .into_iter()
                    .map(|c| (c.id.clone(), c)),
            );
        }
        if certs_changed || origins_changed {
            grants.extend(
                self.store
                    .list_tenants()
                    .await?
                    .into_iter()
                    .map(|t| (t.id.clone(), t)),
            );
        }
        Ok(Distribution {
            revision,
            frame,
            certificates,
            origins,
            grants,
        })
    }

    pub(super) async fn record_receipt(
        &self,
        node: &NodeId,
        session_id: u64,
        receipt: CertificateReceiptV1,
    ) -> Result<(), HubError> {
        if !matches!(receipt.protocol.as_str(), "h2" | "http/1.1" | "h3")
            || receipt.listener.port() == 0
        {
            return Ok(());
        }
        let observation = Observation {
            target: node.to_string(),
            operation: receipt.operation,
            deployment: receipt.deployment,
            fingerprint: receipt.fingerprint,
            protocol: receipt.protocol,
            listener: receipt.listener.to_string(),
        };
        loop {
            if self
                .sessions
                .read()
                .await
                .get(node)
                .is_none_or(|s| s.session_id != session_id || s.queued_rev < receipt.revision)
            {
                return Ok(());
            }
            let Some(mut record) = self.store.get_certificate_lifecycle(&receipt.id).await? else {
                return Ok(());
            };
            if record.is_resolver()
                || receipt.revision < record.revision
                || record.state.observations.get(node.as_str()) == Some(&observation)
                || record
                    .state
                    .observe(
                        observation.clone(),
                        (now_unix_ms() / 1000).try_into().unwrap_or(i64::MAX),
                    )
                    .is_err()
            {
                return Ok(());
            }
            let version = record.version;
            match self.store.commit_certificate_lifecycle(record).await {
                Ok(_) => return Ok(()),
                Err(StoreError::Conflict) => {
                    if self
                        .store
                        .get_certificate_lifecycle(&receipt.id)
                        .await?
                        .is_none_or(|record| record.version == version)
                    {
                        return Ok(());
                    }
                }
                Err(error) => return Err(error.into()),
            }
        }
    }
}
