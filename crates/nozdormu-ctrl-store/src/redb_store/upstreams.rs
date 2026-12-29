use super::{
    CtrlDeltaOp, ReadableTable, RedbCtrlStore, Revision, SITES, SiteConfig, StoreError, UPSTREAMS,
    UpstreamPoolConfig, append_changelog_in_txn, validate_edge_commit_in_txn,
};
use crate::upstreams::{site_pools, upstream_id};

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
                let mut pools = txn.open_table(UPSTREAMS)?;
                let current: Option<UpstreamPoolConfig> = pools
                    .get(id.as_str())?
                    .map(|v| serde_json::from_slice(v.value()))
                    .transpose()?;
                if current != previous {
                    return Err(StoreError::Conflict);
                }
                let op = if let Some(pool) = next {
                    if previous.is_none() {
                        for entry in txn.open_table(SITES)?.iter()? {
                            let site: SiteConfig = serde_json::from_slice(entry?.1.value())?;
                            if site.tenant_id != pool.tenant_id && site_pools(&site).contains(&id) {
                                return Err(StoreError::Conflict);
                            }
                        }
                    }
                    pools.insert(id.as_str(), serde_json::to_vec(&pool)?.as_slice())?;
                    CtrlDeltaOp::UpsertUpstream(Box::new(pool))
                } else {
                    pools.remove(id.as_str())?;
                    CtrlDeltaOp::DeleteUpstream(id)
                };
                drop(pools);
                let event = append_changelog_in_txn(txn, op)?;
                validate_edge_commit_in_txn(txn, &event)?;
                Ok(event.revision)
            })
            .await?;
        self.notify_revision(revision);
        Ok(revision)
    }
}
