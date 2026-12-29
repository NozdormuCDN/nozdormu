use super::{
    CtrlDeltaOp, PgCtrlStore, Revision, StoreError, UpstreamPoolConfig, UpstreamPoolId,
    append_pg_changelog, validate_pg_edge_commit,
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
        let current: Option<UpstreamPoolConfig> = txn
            .query_opt(
                "SELECT payload_json FROM ctrl_upstreams WHERE id=$1",
                &[&id.as_str()],
            )
            .await?
            .map(|r| serde_json::from_str(r.get(0)))
            .transpose()?;
        if current != previous {
            return Err(StoreError::Conflict);
        }
        let op = if let Some(pool) = next {
            if previous.is_none()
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
            txn.execute(
                "INSERT INTO ctrl_upstreams (id, tenant_id, payload_json) VALUES ($1,$2,$3)
                         ON CONFLICT(id) DO UPDATE SET payload_json=EXCLUDED.payload_json",
                &[
                    &id.as_str(),
                    &pool.tenant_id.as_str(),
                    &serde_json::to_string(&pool)?,
                ],
            )
            .await?;
            CtrlDeltaOp::UpsertUpstream(Box::new(pool))
        } else {
            txn.execute("DELETE FROM ctrl_upstreams WHERE id=$1", &[&id.as_str()])
                .await?;
            CtrlDeltaOp::DeleteUpstream(id)
        };
        let event = append_pg_changelog(&txn, op).await?;
        validate_pg_edge_commit(&txn, &event).await?;
        txn.commit().await?;
        self.notify_local(event.revision);
        Ok(event.revision)
    }
}
