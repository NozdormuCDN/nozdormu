use super::{
    ACME_CERTS, ACME_RENEWAL, CERTS, CertId, CertificateLifecycle, Change, CtrlDeltaOp, Intent,
    LIFECYCLES, ReadableTable, RedbCtrlStore, Revision, SITES, SiteConfig, SiteId, StoreError,
    TENANTS, WriteTransaction, append_changelog_in_txn, validate_edge_commit_in_txn,
};
use crate::certificates::{Publication, site_changes};

pub(super) fn publish(txn: &WriteTransaction, op: CtrlDeltaOp) -> Result<Revision, StoreError> {
    match &op {
        CtrlDeltaOp::UpsertCert(cert) => {
            txn.open_table(CERTS)?
                .insert(cert.id.as_str(), serde_json::to_vec(cert)?.as_slice())?;
        }
        CtrlDeltaOp::DeleteCert(id) => {
            txn.open_table(CERTS)?.remove(id.as_str())?;
        }

        CtrlDeltaOp::UpsertUpstream(pool) => {
            txn.open_table(super::UPSTREAMS)?
                .insert(pool.id.as_str(), serde_json::to_vec(pool)?.as_slice())?;
        }
        CtrlDeltaOp::DeleteUpstream(id) => {
            txn.open_table(super::UPSTREAMS)?.remove(id.as_str())?;
        }
        _ => return Err(StoreError::Conflict),
    }
    let event = append_changelog_in_txn(txn, op)?;
    validate_edge_commit_in_txn(txn, &event)?;
    Ok(event.revision)
}

pub(super) fn change_in_txn(
    txn: &WriteTransaction,
    id: &CertId,
    change: Change,
) -> Result<(Option<CertificateLifecycle>, Option<Revision>), StoreError> {
    let mut table = txn.open_table(LIFECYCLES)?;
    let prior: Option<CertificateLifecycle> = table
        .get(id.as_str())?
        .map(|v| serde_json::from_slice(v.value()))
        .transpose()?;
    let current: Option<super::CertificateBundleDto> = txn
        .open_table(CERTS)?
        .get(id.as_str())?
        .map(|v| serde_json::from_slice(v.value()))
        .transpose()?;
    let adopting = matches!(change, Change::Adopt(..));
    let origin = match change.origin_write() {
        Some(pool) => super::upstreams::get_pool(txn, &pool)?,
        None => None,
    };
    let publication = change.prepare(id, prior.as_ref(), current, origin)?;
    if let Some(record) = publication.record.as_ref().filter(|r| !r.state.withdrawn) {
        let tenant = txn
            .open_table(TENANTS)?
            .get(record.tenant().as_str())?
            .map(|v| serde_json::from_slice(v.value()))
            .transpose()?;
        record.validate_grant(tenant.as_ref())?;
    }
    if let Some(reservation) = publication.reservation(prior.as_ref()) {
        for entry in table.iter()? {
            reservation.check_managed(entry?.1.value())?;
        }
        for entry in txn.open_table(CERTS)?.iter()? {
            reservation.check_external(entry?.1.value())?;
        }
    }
    if adopting {
        txn.open_table(ACME_CERTS)?.remove(id.as_str())?;
        txn.open_table(ACME_RENEWAL)?.remove(id.as_str())?;
    }
    let Publication { mut record, event } = publication;
    let mut revision = None;
    if let Some(op) = event {
        let published = publish(txn, op)?;
        revision = Some(published);
        if let Some(entry) = &mut record {
            entry.revision = published;
        }
    }
    if let Some(entry) = &record {
        table.insert(id.as_str(), serde_json::to_vec(entry)?.as_slice())?;
    }
    Ok((record, revision))
}

impl RedbCtrlStore {
    pub(super) async fn change_tenant(
        &self,
        id: super::TenantId,
        tenant: Option<super::TenantConfig>,
    ) -> Result<bool, StoreError> {
        let (existed, revision) = self
            .write_task(move |txn| {
                let mut table = txn.open_table(TENANTS)?;
                let old = table
                    .get(id.as_str())?
                    .map(|v| serde_json::from_slice(v.value()))
                    .transpose()?;
                if let Some(value) = &tenant {
                    table.insert(id.as_str(), serde_json::to_vec(value)?.as_slice())?;
                } else {
                    table.remove(id.as_str())?;
                }
                let mut revision = None;
                if crate::certificates::access_changed(old.as_ref(), tenant.as_ref()) {
                    for entry in txn.open_table(CERTS)?.iter()? {
                        let cert: super::CertificateBundleDto =
                            serde_json::from_slice(entry?.1.value())?;
                        if cert.tenant_id == id {
                            revision = Some(
                                append_changelog_in_txn(
                                    txn,
                                    CtrlDeltaOp::UpsertCert(Box::new(cert)),
                                )?
                                .revision,
                            );
                        }
                    }
                    for entry in txn.open_table(super::UPSTREAMS)?.iter()? {
                        let pool: super::UpstreamPoolConfig =
                            serde_json::from_slice(entry?.1.value())?;
                        if pool.tenant_id == id && pool.origin_mtls.is_some() {
                            revision = Some(
                                append_changelog_in_txn(
                                    txn,
                                    CtrlDeltaOp::UpsertUpstream(Box::new(pool)),
                                )?
                                .revision,
                            );
                        }
                    }
                }
                Ok((old.is_some(), revision))
            })
            .await?;
        if let Some(rev) = revision {
            self.notify_revision(rev);
        }
        Ok(existed)
    }

    pub(super) async fn change_certificate(
        &self,
        id: CertId,
        change: Change,
    ) -> Result<(Option<CertificateLifecycle>, Option<Revision>), StoreError> {
        let _guard = self.edge_commit_lock.lock().await;
        let result = self
            .write_task(move |txn| change_in_txn(txn, &id, change))
            .await?;
        if let Some(rev) = result.1 {
            self.notify_revision(rev);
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
        let revision = self
            .write_task(move |txn| {
                let old = txn
                    .open_table(SITES)?
                    .get(id.as_str())?
                    .map(|v| serde_json::from_slice(v.value()))
                    .transpose()?;
                if site.is_none() && old.is_none() {
                    return Ok(None);
                }
                if let Some(candidate) = &site {
                    let pools = txn.open_table(super::UPSTREAMS)?;
                    for key in crate::upstreams::site_pools(candidate) {
                        if let Some(row) = pools.get(key.as_str())? {
                            let pool: super::UpstreamPoolConfig =
                                serde_json::from_slice(row.value())?;
                            if pool.tenant_id != candidate.tenant_id {
                                return Err(StoreError::Conflict);
                            }
                        }
                    }
                }
                let mut changes: Vec<_> = site_changes(old.as_ref(), site.as_mut(), intents)?
                    .into_iter()
                    .collect();
                changes.sort_by_key(|(_, change)| !matches!(change, Change::Site(_, None)));
                for (cert, change) in changes {
                    change_in_txn(txn, &cert, change)?;
                }
                let op = if let Some(site) = site {
                    txn.open_table(SITES)?
                        .insert(id.as_str(), serde_json::to_vec(&site)?.as_slice())?;
                    CtrlDeltaOp::UpsertSite(Box::new(site))
                } else {
                    txn.open_table(SITES)?.remove(id.as_str())?;
                    CtrlDeltaOp::DeleteSite(id)
                };
                let event = append_changelog_in_txn(txn, op)?;
                validate_edge_commit_in_txn(txn, &event)?;
                Ok(Some(event.revision))
            })
            .await?;
        if let Some(rev) = revision {
            self.notify_revision(rev);
        }
        Ok(revision)
    }
}
