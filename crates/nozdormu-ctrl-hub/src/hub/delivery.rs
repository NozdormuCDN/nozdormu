use std::collections::HashMap;

use super::{HubError, WatchHub};
use nozdormu_ctrl_store::{DeltaResult, StoreError, now_unix_ms};
use nozdormu_proto::{
    CertId, CertificateBundleDto, CertificateReceiptV1, CtrlToEdgeFrame, EdgeCertificateBundle,
    EdgeConfigDeltaOp, NodeId, Revision, TenantConfig, TenantId, check_delta_batch_wire_limit,
};
use zilliax::hosted::Observation;

pub(super) struct Distribution {
    pub(super) revision: Revision,
    frame: CtrlToEdgeFrame,
    certificates: HashMap<CertId, CertificateBundleDto>,
    grants: HashMap<TenantId, TenantConfig>,
}

impl Distribution {
    fn permits(&self, node: &NodeId, cert: &EdgeCertificateBundle) -> bool {
        let Some(current) = self.certificates.get(&cert.id) else {
            return false;
        };
        let Some(tenant) = self.grants.get(&cert.tenant_id) else {
            return false;
        };
        if !tenant.enabled
            || current.tenant_id != cert.tenant_id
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
            Some(grant) => {
                grant
                    .targets
                    .as_ref()
                    .is_none_or(|targets| targets.contains(node.as_str()))
                    && cert.subjects.iter().all(|name| grant.allows(name))
            }
            None => cert.delivery.is_none(),
        }
    }

    pub(super) fn for_session(&self, node: &NodeId, cursor: Revision) -> CtrlToEdgeFrame {
        let mut frame = self.frame.clone();
        match &mut frame {
            CtrlToEdgeFrame::FullSnapshot(snap) => {
                snap.certificates.retain(|cert| self.permits(node, cert));
            }
            CtrlToEdgeFrame::FullSnapshotV2(v2) => v2
                .snapshot
                .certificates
                .retain(|cert| self.permits(node, cert)),
            CtrlToEdgeFrame::DeltaBatch {
                from_rev, events, ..
            }
            | CtrlToEdgeFrame::DeltaBatchV2 {
                from_rev, events, ..
            } => {
                *from_rev = cursor;
                events.drain(..events.partition_point(|event| event.revision <= cursor));
                for event in events {
                    if let EdgeConfigDeltaOp::UpsertCert(cert) = &event.op
                        && !self.permits(node, cert)
                    {
                        event.op = EdgeConfigDeltaOp::DeleteCert(cert.id.clone());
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
            let changed = events
                .iter()
                .any(|e| matches!(e.op, EdgeConfigDeltaOp::UpsertCert(_)));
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
                delta = Some((to_rev, frame, changed));
            }
        }
        let (revision, frame, changed) = if let Some(batch) = delta {
            batch
        } else if mig.migration_committed {
            let v2 = self.store.build_edge_snapshot_v2(&self.cipher).await?;
            (
                v2.snapshot.revision,
                CtrlToEdgeFrame::FullSnapshotV2(v2),
                true,
            )
        } else {
            let snap = self.store.build_edge_snapshot(&self.cipher).await?;
            (snap.revision, CtrlToEdgeFrame::FullSnapshot(snap), true)
        };
        let mut certificates = HashMap::new();
        let mut grants = HashMap::new();
        if changed {
            certificates.extend(
                self.store
                    .list_certificates(None)
                    .await?
                    .into_iter()
                    .map(|c| (c.id.clone(), c)),
            );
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
