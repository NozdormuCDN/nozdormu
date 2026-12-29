use crate::StoreError;
use nozdormu_proto::{SiteConfig, UpstreamPoolConfig, UpstreamPoolId};

pub(crate) fn upstream_id(
    previous: Option<&UpstreamPoolConfig>,
    next: Option<&UpstreamPoolConfig>,
) -> Result<UpstreamPoolId, StoreError> {
    if let (Some(old), Some(new)) = (previous, next)
        && (old.id != new.id || old.tenant_id != new.tenant_id)
    {
        return Err(StoreError::Conflict);
    }
    let pool = next.or(previous).ok_or(StoreError::Conflict)?;
    Ok(pool.id.clone())
}

pub(crate) fn site_pools(site: &SiteConfig) -> std::collections::BTreeSet<&UpstreamPoolId> {
    std::iter::once(&site.upstream_pool)
        .chain(site.origin_shield.as_ref())
        .collect()
}
