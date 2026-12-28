use super::{
    CERTS, CertId, CertificateLifecycle, Change, CtrlDeltaOp, Intent, LIFECYCLES, ReadableTable,
    RedbCtrlStore, Revision, SITES, SiteConfig, SiteId, StoreError, WriteTransaction,
    append_changelog_in_txn, validate_edge_commit_in_txn,
};
use crate::certificates::{Publication, site_changes};

fn change_in_txn(
    txn: &WriteTransaction,
    id: &CertId,
    change: Change,
) -> Result<(Option<CertificateLifecycle>, Option<Revision>), StoreError> {
    let mut table = txn.open_table(LIFECYCLES)?;
    let prior = table
        .get(id.as_str())?
        .map(|v| serde_json::from_slice(v.value()))
        .transpose()?;
    let current = txn
        .open_table(CERTS)?
        .get(id.as_str())?
        .map(|v| serde_json::from_slice(v.value()))
        .transpose()?;
    let Publication { mut record, event } = change.prepare(id, prior.as_ref(), current)?;
    let mut revision = None;
    if let Some(op) = event {
        match &op {
            CtrlDeltaOp::UpsertCert(cert) => {
                txn.open_table(CERTS)?
                    .insert(id.as_str(), serde_json::to_vec(&cert)?.as_slice())?;
            }
            CtrlDeltaOp::DeleteCert(_) => {
                txn.open_table(CERTS)?.remove(id.as_str())?;
            }
            _ => return Err(StoreError::Conflict),
        }
        let event = append_changelog_in_txn(txn, op)?;
        validate_edge_commit_in_txn(txn, &event)?;
        revision = Some(event.revision);
        if let Some(entry) = &mut record {
            entry.revision = event.revision;
        }
    }
    if let Some(entry) = &record {
        table.insert(id.as_str(), serde_json::to_vec(entry)?.as_slice())?;
    }
    Ok((record, revision))
}

impl RedbCtrlStore {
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
                for (cert, change) in site_changes(old.as_ref(), site.as_mut(), intents)? {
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
