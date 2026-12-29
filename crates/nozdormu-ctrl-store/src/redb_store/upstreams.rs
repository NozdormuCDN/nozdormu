use super::{
    Change, CtrlDeltaOp, ReadableTable, RedbCtrlStore, Revision, SITES, SiteConfig, StoreError,
    UPSTREAMS, UpstreamPoolConfig, UpstreamPoolId, WriteTransaction,
};
use crate::upstreams::{site_pools, upstream_id};

pub(super) fn get_pool(
    txn: &WriteTransaction,
    id: &UpstreamPoolId,
) -> Result<Option<UpstreamPoolConfig>, StoreError> {
    Ok(txn
        .open_table(UPSTREAMS)?
        .get(id.as_str())?
        .map(|v| serde_json::from_slice(v.value()))
        .transpose()?)
}

impl RedbCtrlStore {
    pub(super) async fn change_upstream(
        &self,
        previous: Option<UpstreamPoolConfig>,
        next: Option<UpstreamPoolConfig>,
    ) -> Result<Revision, StoreError> {
        let id = upstream_id(previous.as_ref(), next.as_ref())?;
        let _guard = self.edge_commit_lock.lock().await;
        let revision = self
            .write_task(move |txn| {
                if get_pool(txn, &id)? != previous {
                    return Err(StoreError::Conflict);
                }
                if let Some(pool) = &next
                    && previous.is_none()
                {
                    for entry in txn.open_table(SITES)?.iter()? {
                        let site: SiteConfig = serde_json::from_slice(entry?.1.value())?;
                        if site.tenant_id != pool.tenant_id && site_pools(&site).contains(&id) {
                            return Err(StoreError::Conflict);
                        }
                    }
                }
                if let Some((cert, change)) = Change::for_pool(previous.as_ref(), next.as_ref()) {
                    return super::certificates::change_in_txn(txn, &cert, change)?
                        .1
                        .ok_or(StoreError::Conflict);
                }
                let op = next.map_or(CtrlDeltaOp::DeleteUpstream(id), |pool| {
                    CtrlDeltaOp::UpsertUpstream(Box::new(pool))
                });
                super::certificates::publish(txn, op)
            })
            .await?;
        self.notify_revision(revision);
        Ok(revision)
    }
}
