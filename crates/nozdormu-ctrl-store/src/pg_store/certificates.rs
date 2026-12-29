use super::{
    CertId, CertificateLifecycle, Change, CtrlDeltaOp, Intent, PgCtrlStore, Revision, SiteConfig,
    SiteId, StoreError, append_pg_changelog, validate_pg_edge_commit,
};
use crate::certificates::{Publication, site_changes};
use tokio_postgres::Transaction;

pub(super) async fn lock_slot(txn: &Transaction<'_>, id: &CertId) -> Result<(), StoreError> {
    txn.query_one(
        "SELECT pg_advisory_xact_lock(1,hashtext($1))",
        &[&id.as_str()],
    )
    .await?;
    Ok(())
}

pub(super) async fn publish(
    txn: &Transaction<'_>,
    op: CtrlDeltaOp,
) -> Result<Revision, StoreError> {
    match &op {
        CtrlDeltaOp::UpsertCert(cert) => {
            txn.execute(
                "INSERT INTO ctrl_certs(id,tenant_id,payload_json) VALUES ($1,$2,$3)
                             ON CONFLICT(id) DO UPDATE SET payload_json=EXCLUDED.payload_json",
                &[
                    &cert.id.as_str(),
                    &cert.tenant_id.as_str(),
                    &serde_json::to_string(cert)?,
                ],
            )
            .await?;
        }
        CtrlDeltaOp::DeleteCert(id) => {
            txn.execute("DELETE FROM ctrl_certs WHERE id=$1", &[&id.as_str()])
                .await?;
        }

        CtrlDeltaOp::UpsertUpstream(pool) => {
            txn.execute(
                "INSERT INTO ctrl_upstreams (id, tenant_id, payload_json) VALUES ($1,$2,$3)
                         ON CONFLICT(id) DO UPDATE SET payload_json=EXCLUDED.payload_json",
                &[
                    &pool.id.as_str(),
                    &pool.tenant_id.as_str(),
                    &serde_json::to_string(pool)?,
                ],
            )
            .await?;
        }
        CtrlDeltaOp::DeleteUpstream(id) => {
            txn.execute("DELETE FROM ctrl_upstreams WHERE id=$1", &[&id.as_str()])
                .await?;
        }
        _ => return Err(StoreError::Conflict),
    }
    let event = append_pg_changelog(txn, op).await?;
    validate_pg_edge_commit(txn, &event).await?;
    Ok(event.revision)
}

pub(super) async fn change_in_txn(
    txn: &Transaction<'_>,
    id: &CertId,
    change: Change,
) -> Result<(Option<CertificateLifecycle>, Option<Revision>), StoreError> {
    let prior: Option<CertificateLifecycle> = txn
        .query_opt(
            "SELECT payload_json FROM ctrl_certificate_lifecycles WHERE id=$1",
            &[&id.as_str()],
        )
        .await?
        .map(|r| serde_json::from_str(r.get(0)))
        .transpose()?;
    let current: Option<super::CertificateBundleDto> = txn
        .query_opt(
            "SELECT payload_json FROM ctrl_certs WHERE id=$1",
            &[&id.as_str()],
        )
        .await?
        .map(|r| serde_json::from_str(r.get(0)))
        .transpose()?;
    let adopting = matches!(change, Change::Adopt(..));
    let origin = match change.origin_write() {
        Some(pool) => super::upstreams::get_pool(txn, &pool).await?,
        None => None,
    };
    let publication = change.prepare(id, prior.as_ref(), current, origin)?;
    if let Some(record) = publication.record.as_ref().filter(|r| !r.state.withdrawn) {
        let tenant = txn
            .query_opt(
                "SELECT payload_json FROM ctrl_tenants WHERE id=$1 FOR SHARE",
                &[&record.tenant().as_str()],
            )
            .await?
            .map(|r| serde_json::from_str(r.get(0)))
            .transpose()?;
        record.validate_grant(tenant.as_ref())?;
    }
    if let Some(reservation) = publication.reservation(prior.as_ref()) {
        txn.query_one("SELECT pg_advisory_xact_lock(3,0)", &[])
            .await?;
        for row in txn
            .query("SELECT payload_json FROM ctrl_certificate_lifecycles", &[])
            .await?
        {
            reservation.check_managed(row.get::<_, &str>(0).as_bytes())?;
        }
        for row in txn
            .query("SELECT payload_json FROM ctrl_certs", &[])
            .await?
        {
            reservation.check_external(row.get::<_, &str>(0).as_bytes())?;
        }
    }
    if adopting {
        txn.execute(
            "WITH removed AS (DELETE FROM ctrl_acme_certs WHERE cert_name=$1)
             DELETE FROM ctrl_acme_renewal_state WHERE cert_name=$1",
            &[&id.as_str()],
        )
        .await?;
    }
    let Publication { mut record, event } = publication;
    let mut revision = None;
    if let Some(op) = event {
        let published = publish(txn, op).await?;
        revision = Some(published);
        if let Some(entry) = &mut record {
            entry.revision = published;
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
    pub(super) async fn change_tenant(
        &self,
        id: super::TenantId,
        tenant: Option<super::TenantConfig>,
    ) -> Result<bool, StoreError> {
        let mut conn = self.pool.checkout().await?;
        let txn = conn.client_mut()?.transaction().await?;
        let old = txn
            .query_opt(
                "SELECT payload_json FROM ctrl_tenants WHERE id=$1 FOR UPDATE",
                &[&id.as_str()],
            )
            .await?
            .map(|r| serde_json::from_str(r.get(0)))
            .transpose()?;
        if let Some(value) = &tenant {
            txn.execute(
                "INSERT INTO ctrl_tenants(id,payload_json) VALUES($1,$2)
                         ON CONFLICT(id) DO UPDATE SET payload_json=EXCLUDED.payload_json",
                &[&id.as_str(), &serde_json::to_string(value)?],
            )
            .await?;
        } else {
            txn.execute("DELETE FROM ctrl_tenants WHERE id=$1", &[&id.as_str()])
                .await?;
        }
        let mut revision = None;
        if crate::certificates::access_changed(old.as_ref(), tenant.as_ref()) {
            let certificates = txn
                .query(
                    "SELECT payload_json FROM ctrl_certs WHERE tenant_id=$1 ORDER BY id FOR SHARE",
                    &[&id.as_str()],
                )
                .await?;
            let pools = txn
                .query(
                    "SELECT payload_json FROM ctrl_upstreams WHERE tenant_id=$1 ORDER BY id FOR SHARE",
                    &[&id.as_str()],
                )
                .await?;
            for row in certificates {
                let cert = serde_json::from_str(row.get(0))?;
                revision = Some(
                    append_pg_changelog(&txn, CtrlDeltaOp::UpsertCert(cert))
                        .await?
                        .revision,
                );
            }
            for row in pools {
                let pool: super::UpstreamPoolConfig = serde_json::from_str(row.get(0))?;
                if pool.origin_mtls.is_some() {
                    revision = Some(
                        append_pg_changelog(&txn, CtrlDeltaOp::UpsertUpstream(Box::new(pool)))
                            .await?
                            .revision,
                    );
                }
            }
        }
        txn.commit().await?;
        if let Some(rev) = revision {
            self.notify_local(rev);
        }
        Ok(old.is_some())
    }

    pub(super) async fn change_certificate(
        &self,
        id: CertId,
        change: Change,
    ) -> Result<(Option<CertificateLifecycle>, Option<Revision>), StoreError> {
        let _guard = self.edge_commit_lock.lock().await;
        let mut conn = self.pool.checkout().await?;
        let txn = conn.client_mut()?.transaction().await?;
        if let Some(pool) = change.origin_write() {
            super::upstreams::lock_pool(&txn, &pool).await?;
        }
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
        if let Some(candidate) = &site {
            for key in crate::upstreams::site_pools(candidate) {
                super::upstreams::lock_pool(&txn, key).await?;
                if txn
                    .query_opt(
                        "SELECT 1 FROM ctrl_upstreams WHERE id=$1 AND tenant_id<>$2",
                        &[&key.as_str(), &candidate.tenant_id.as_str()],
                    )
                    .await?
                    .is_some()
                {
                    return Err(StoreError::Conflict);
                }
            }
        }
        let changes = site_changes(old.as_ref(), site.as_mut(), intents)?;
        for cert in changes.keys() {
            lock_slot(&txn, cert).await?;
        }
        if changes.len() > 1 {
            txn.query_one("SELECT pg_advisory_xact_lock(3,0)", &[])
                .await?;
        }
        let mut changes: Vec<_> = changes.into_iter().collect();
        changes.sort_by_key(|(_, change)| !matches!(change, Change::Site(_, None)));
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
