use super::{
    Change, CtrlDeltaOp, PgCtrlStore, Revision, StoreError, UpstreamPoolConfig, UpstreamPoolId,
};
use crate::upstreams::upstream_id;
use tokio_postgres::Transaction;

pub(super) async fn lock_pool(
    txn: &Transaction<'_>,
    id: &UpstreamPoolId,
) -> Result<(), StoreError> {
    txn.query_one(
        "SELECT pg_advisory_xact_lock(6,hashtext($1))",
        &[&id.as_str()],
    )
    .await?;
    Ok(())
}

pub(super) async fn get_pool(
    txn: &Transaction<'_>,
    id: &UpstreamPoolId,
) -> Result<Option<UpstreamPoolConfig>, StoreError> {
    Ok(txn
        .query_opt(
            "SELECT payload_json FROM ctrl_upstreams WHERE id=$1",
            &[&id.as_str()],
        )
        .await?
        .map(|r| serde_json::from_str(r.get(0)))
        .transpose()?)
}

impl PgCtrlStore {
    pub(super) async fn change_upstream(
        &self,
        previous: Option<UpstreamPoolConfig>,
        next: Option<UpstreamPoolConfig>,
    ) -> Result<Revision, StoreError> {
        let id = upstream_id(previous.as_ref(), next.as_ref())?;
        let _guard = self.edge_commit_lock.lock().await;
        let mut conn = self.pool.checkout().await?;
        let txn = conn.client_mut()?.transaction().await?;
        lock_pool(&txn, &id).await?;
        if get_pool(&txn, &id).await? != previous {
            return Err(StoreError::Conflict);
        }
        if let Some(pool) = &next
            && previous.is_none()
            && txn
                .query_opt(
                    "SELECT 1 FROM ctrl_sites WHERE tenant_id<>$1 AND
                            ($2=payload_json::jsonb->>'upstream_pool' OR
                             $2=payload_json::jsonb->>'origin_shield') LIMIT 1",
                    &[&pool.tenant_id.as_str(), &id.as_str()],
                )
                .await?
                .is_some()
        {
            return Err(StoreError::Conflict);
        }
        let revision =
            if let Some((cert, change)) = Change::for_pool(previous.as_ref(), next.as_ref()) {
                super::certificates::lock_slot(&txn, &cert).await?;
                super::certificates::change_in_txn(&txn, &cert, change)
                    .await?
                    .1
                    .ok_or(StoreError::Conflict)?
            } else {
                let op = next.map_or(CtrlDeltaOp::DeleteUpstream(id), |pool| {
                    CtrlDeltaOp::UpsertUpstream(Box::new(pool))
                });
                super::certificates::publish(&txn, op).await?
            };
        txn.commit().await?;
        self.notify_local(revision);
        Ok(revision)
    }
}
