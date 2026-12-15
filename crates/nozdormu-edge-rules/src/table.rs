//! `ArcSwap`-backed per-site governance bundle combining ACL, GCRA rate limiter, URL Auth,
//! `dredge` multi-pattern rules, and compression settings.

use std::collections::HashMap;
use std::sync::Arc;

use arc_swap::ArcSwap;
use nozdormu_proto::{CompressionConfig, EdgeSiteConfig, SiteId};

use crate::acl::IpCidrAcl;
use crate::error::RulesError;
use crate::rate_limit::GcraRateLimiter;
use crate::rules::EdgeRuleEngine;
use crate::url_auth::UrlAuthVerifier;

/// Compiled governance bundle for a single [`EdgeSiteConfig`].
#[derive(Debug)]
pub struct CompiledSiteGovernance {
    /// Compiled IPv4/IPv6 CIDR radix ACL.
    pub acl: IpCidrAcl,
    /// Optional 64-shard atomic GCRA rate limiter.
    pub rate_limiter: Option<Arc<GcraRateLimiter>>,
    /// Optional constant-time HMAC-SHA256 URL Auth verifier.
    pub url_auth: Option<UrlAuthVerifier>,
    /// Compiled `dredge` + `dredge-chimera` multi-pattern rule engine.
    pub rule_engine: EdgeRuleEngine,
    /// Pure-Rust Gzip/Brotli compression configuration.
    pub compression: CompressionConfig,
}

impl CompiledSiteGovernance {
    /// Compiles all governance subsystems from an [`EdgeSiteConfig`].
    ///
    /// # Errors
    ///
    /// Returns [`RulesError`] if any CIDR or rule pattern is invalid.
    pub fn compile(site: &EdgeSiteConfig) -> Result<Self, RulesError> {
        Self::compile_preserving_limiter(site, None)
    }

    fn compile_preserving_limiter(
        site: &EdgeSiteConfig,
        existing_limiter: Option<&Arc<CompiledSiteGovernance>>,
    ) -> Result<Self, RulesError> {
        let acl = IpCidrAcl::compile(&site.acl)?;
        let rate_limiter = site.rate_limit.as_ref().map(|cfg| {
            if let Some(prev) = existing_limiter.and_then(|g| g.rate_limiter.as_ref())
                && prev.config() == cfg
            {
                return Arc::clone(prev);
            }
            Arc::new(GcraRateLimiter::new(cfg.clone()))
        });
        let url_auth = site.url_auth.as_ref().map(UrlAuthVerifier::new);
        let rule_engine = EdgeRuleEngine::compile(&site.rules)?;
        Ok(Self {
            acl,
            rate_limiter,
            url_auth,
            rule_engine,
            compression: site.compression.clone(),
        })
    }
}

/// Lock-free, hot-reloadable mapping from [`SiteId`] to [`CompiledSiteGovernance`].
#[derive(Debug, Default)]
pub struct SiteGovernanceTable {
    inner: ArcSwap<HashMap<SiteId, Arc<CompiledSiteGovernance>>>,
}

impl SiteGovernanceTable {
    /// Creates an empty [`SiteGovernanceTable`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Compiles and atomically installs governance bundles for all supplied `sites`.
    ///
    /// # Errors
    ///
    /// Returns [`RulesError`] if any site has an invalid CIDR or regex rule; on error the
    /// previously active snapshot remains untouched.
    pub fn reload_from_sites(&self, sites: &[EdgeSiteConfig]) -> Result<(), RulesError> {
        let current = self.inner.load();
        let mut next = HashMap::with_capacity(sites.len());
        for site in sites {
            let existing = current.get(&site.id);
            let compiled = CompiledSiteGovernance::compile_preserving_limiter(site, existing)?;
            next.insert(site.id.clone(), Arc::new(compiled));
        }
        self.inner.store(Arc::new(next));
        Ok(())
    }

    /// Compiles and atomically installs a single site's governance bundle (used for Stage 4 deltas).
    ///
    /// # Errors
    ///
    /// Returns [`RulesError`] if the site's CIDR or regex rules fail compilation.
    pub fn upsert_site(&self, site: &EdgeSiteConfig) -> Result<(), RulesError> {
        let compiled = Arc::new(CompiledSiteGovernance::compile(site)?);
        let current = self.inner.load();
        let mut next = (**current).clone();
        next.insert(site.id.clone(), compiled);
        self.inner.store(Arc::new(next));
        Ok(())
    }

    /// Atomically removes a site's governance bundle.
    pub fn remove_site(&self, site_id: &SiteId) {
        let current = self.inner.load();
        if !current.contains_key(site_id) {
            return;
        }
        let mut next = (**current).clone();
        next.remove(site_id);
        self.inner.store(Arc::new(next));
    }

    /// Looks up the compiled governance bundle for `site_id`.
    #[must_use]
    pub fn get(&self, site_id: &SiteId) -> Option<Arc<CompiledSiteGovernance>> {
        self.inner.load().get(site_id).map(Arc::clone)
    }
}

#[cfg(test)]
mod tests {
    use nozdormu_proto::{
        CachePolicyConfig, EdgeRuleAction, EdgeRuleConfig, IpAclConfig, SiteWafBinding, TenantId,
        UpstreamPoolId,
    };

    use super::*;

    #[test]
    fn arcswap_table_reloads_atomically() {
        let table = SiteGovernanceTable::new();
        let site = EdgeSiteConfig {
            id: SiteId::new("s1"),
            tenant_id: TenantId::new("t1"),
            hosts: vec!["example.com".to_owned()],
            upstream_pool: UpstreamPoolId::new("p1"),
            origin_shield: None,
            cache_policy: CachePolicyConfig::default(),
            rules: vec![EdgeRuleConfig {
                id: 1,
                priority: 1,
                match_host: None,
                path_regex: "^/old$".to_owned(),
                caseless: false,
                action: EdgeRuleAction::RewritePath {
                    template: "/new".to_owned(),
                },
            }],
            acl: IpAclConfig::default(),
            rate_limit: None,
            url_auth: None,
            compression: CompressionConfig::default(),
            waf: SiteWafBinding::default(),
            h3_alt_svc: false,
        };

        table.reload_from_sites(&[site]).unwrap();
        assert!(table.get(&SiteId::new("s1")).is_some());
        table.remove_site(&SiteId::new("s1"));
        assert!(table.get(&SiteId::new("s1")).is_none());
    }
}
