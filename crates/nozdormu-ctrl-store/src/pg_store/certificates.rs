use super::{
    CertId, CertificateLifecycle, Change, CtrlDeltaOp, Intent, PgCtrlStore, Revision, SiteConfig,
    SiteId, StoreError, append_pg_changelog, validate_pg_edge_commit,
};
use crate::certificates::{Publication, site_changes};
use tokio_postgres::Transaction;

async fn lock_slot(txn: &Transaction<'_>, id: &CertId) -> Result<(), StoreError> {
    txn.query_one(
        "SELECT pg_advisory_xact_lock(1,hashtext($1))",
        &[&id.as_str()],
    )
    .await?;
    Ok(())
}

async fn change_in_txn(
    txn: &Transaction<'_>,
    id: &CertId,
    change: Change,
) -> Result<(Option<CertificateLifecycle>, Option<Revision>), StoreError> {
    let prior = txn
        .query_opt(
            "SELECT payload_json FROM ctrl_certificate_lifecycles WHERE id=$1",
            &[&id.as_str()],
        )
        .await?
        .map(|r| serde_json::from_str(r.get(0)))
        .transpose()?;
    let current = txn
        .query_opt(
            "SELECT payload_json FROM ctrl_certs WHERE id=$1",
            &[&id.as_str()],
        )
        .await?
        .map(|r| serde_json::from_str(r.get(0)))
        .transpose()?;
    let Publication { mut record, event } = change.prepare(id, prior.as_ref(), current)?;
    let mut revision = None;
    if let Some(op) = event {
        match &op {
            CtrlDeltaOp::UpsertCert(cert) => {
                txn.execute(
                    "INSERT INTO ctrl_certs(id,tenant_id,payload_json) VALUES ($1,$2,$3)
                             ON CONFLICT(id) DO UPDATE SET payload_json=EXCLUDED.payload_json",
                    &[
                        &id.as_str(),
                        &cert.tenant_id.as_str(),
                        &serde_json::to_string(&cert)?,
                    ],
                )
                .await?;
            }
            CtrlDeltaOp::DeleteCert(_) => {
                txn.execute("DELETE FROM ctrl_certs WHERE id=$1", &[&id.as_str()])
                    .await?;
            }
            _ => return Err(StoreError::Conflict),
        }
        let event = append_pg_changelog(txn, op).await?;
        validate_pg_edge_commit(txn, &event).await?;
        revision = Some(event.revision);
        if let Some(entry) = &mut record {
            entry.revision = event.revision;
        }
    }
    if let Some(entry) = &record {
        txn.execute(
            "INSERT INTO ctrl_certificate_lifecycles(id,tenant_id,payload_json) VALUES ($1,$2,$3)
                     ON CONFLICT(id) DO UPDATE SET payload_json=EXCLUDED.payload_json",
            &[
                &id.as_str(),
                &entry.state.intent.plan.slot.tenant,
                &serde_json::to_string(&entry)?,
            ],
        )
        .await?;
    }
    Ok((record, revision))
}

impl PgCtrlStore {
    pub(super) async fn change_certificate(
        &self,
        id: CertId,
        change: Change,
    ) -> Result<(Option<CertificateLifecycle>, Option<Revision>), StoreError> {
        let _guard = self.edge_commit_lock.lock().await;
        let mut conn = self.pool.checkout().await?;
        let txn = conn.client_mut()?.transaction().await?;
        lock_slot(&txn, &id).await?;
        let result = change_in_txn(&txn, &id, change).await?;
        txn.commit().await?;
        if let Some(rev) = result.1 {
            self.notify_local(rev);
        }
        Ok(result)
    }

    pub(super) async fn change_site(
        &self,
        id: SiteId,
        mut site: Option<SiteConfig>,
        intents: Vec<Intent>,
    ) -> Result<Option<Revision>, StoreError> {
        let _guard = self.edge_commit_lock.lock().await;
        let mut conn = self.pool.checkout().await?;
        let txn = conn.client_mut()?.transaction().await?;
        txn.query_one(
            "SELECT pg_advisory_xact_lock(2,hashtext($1))",
            &[&id.as_str()],
        )
        .await?;
        let old = txn
            .query_opt(
                "SELECT payload_json FROM ctrl_sites WHERE id=$1",
                &[&id.as_str()],
            )
            .await?
            .map(|r| serde_json::from_str(r.get(0)))
            .transpose()?;
        if site.is_none() && old.is_none() {
            return Ok(None);
        }
        let changes = site_changes(old.as_ref(), site.as_mut(), intents)?;
        for cert in changes.keys() {
            lock_slot(&txn, cert).await?;
        }
        for (cert, change) in changes {
            change_in_txn(&txn, &cert, change).await?;
        }
        let op = if let Some(site) = site {
            txn.execute(
                "INSERT INTO ctrl_sites(id,tenant_id,payload_json) VALUES ($1,$2,$3)
                         ON CONFLICT(id) DO UPDATE SET payload_json=EXCLUDED.payload_json",
                &[
                    &id.as_str(),
                    &site.tenant_id.as_str(),
                    &serde_json::to_string(&site)?,
                ],
            )
            .await?;
            CtrlDeltaOp::UpsertSite(Box::new(site))
        } else {
            txn.execute("DELETE FROM ctrl_sites WHERE id=$1", &[&id.as_str()])
                .await?;
            CtrlDeltaOp::DeleteSite(id)
        };
        let event = append_pg_changelog(&txn, op).await?;
        validate_pg_edge_commit(&txn, &event).await?;
        txn.commit().await?;
        self.notify_local(event.revision);
        Ok(Some(event.revision))
    }
}
