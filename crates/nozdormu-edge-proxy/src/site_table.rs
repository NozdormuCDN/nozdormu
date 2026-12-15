//! Hot-reloadable host-to-site lookup table supporting exact and single-label wildcards.

use std::collections::HashMap;
use std::sync::Arc;

use nozdormu_proto::{EdgeSiteConfig, SiteId};

/// Immutable site routing snapshot held inside `ArcSwap` by [`ProxyPipeline`](crate::ProxyPipeline).
#[derive(Debug, Default, Clone)]
pub struct SiteTable {
    exact: HashMap<String, Arc<EdgeSiteConfig>>,
    wildcard: HashMap<String, Arc<EdgeSiteConfig>>,
    by_id: HashMap<String, Arc<EdgeSiteConfig>>,
    default_site: Option<Arc<EdgeSiteConfig>>,
}

impl SiteTable {
    /// Creates an empty [`SiteTable`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Builds a [`SiteTable`] from a slice of [`EdgeSiteConfig`] entries.
    #[must_use]
    pub fn from_sites(sites: &[EdgeSiteConfig]) -> Self {
        let mut table = Self::new();
        for site in sites {
            table.insert_site(&Arc::new(site.clone()));
        }
        table
    }

    /// Sets a fallback site matched when no host pattern matches.
    #[must_use]
    pub fn with_default_site(mut self, site: Option<Arc<EdgeSiteConfig>>) -> Self {
        self.default_site = site;
        self
    }

    /// Registers a site for all of its configured `hosts` patterns (`exact`, `*.example.com`, or `*`).
    pub fn insert_site(&mut self, site: &Arc<EdgeSiteConfig>) {
        self.by_id
            .insert(site.id.as_str().to_owned(), Arc::clone(site));
        for host in &site.hosts {
            let trimmed = host.trim();
            if trimmed == "*" {
                self.default_site = Some(Arc::clone(site));
                continue;
            }
            let normalized = normalize_host(trimmed);
            if let Some(base) = normalized.strip_prefix("*.") {
                if !base.is_empty() && !base.contains('*') {
                    self.wildcard.insert(base.to_owned(), Arc::clone(site));
                }
            } else if !normalized.is_empty() {
                self.exact.insert(normalized, Arc::clone(site));
            }
        }
    }

    /// Resolves a site by normalized host (`exact` -> single-label `wildcard` -> `default_site`).
    #[must_use]
    pub fn resolve(&self, host: &str) -> Option<Arc<EdgeSiteConfig>> {
        let normalized = normalize_host(host);
        if let Some(site) = self.exact.get(&normalized) {
            return Some(Arc::clone(site));
        }
        if let Some((label, parent)) = normalized.split_once('.')
            && !label.is_empty()
            && let Some(site) = self.wildcard.get(parent)
        {
            return Some(Arc::clone(site));
        }
        self.default_site.as_ref().map(Arc::clone)
    }

    /// Looks up a registered site by its [`SiteId`].
    #[must_use]
    pub fn find_by_id(&self, id: &SiteId) -> Option<Arc<EdgeSiteConfig>> {
        self.by_id.get(id.as_str()).map(Arc::clone)
    }

    /// Returns all unique [`EdgeSiteConfig`]s registered in this table.
    #[must_use]
    pub fn all_sites(&self) -> Vec<EdgeSiteConfig> {
        self.by_id.values().map(|s| (**s).clone()).collect()
    }
}

fn normalize_host(host: &str) -> String {
    let trimmed = host.trim();
    trimmed
        .strip_suffix('.')
        .unwrap_or(trimmed)
        .to_ascii_lowercase()
}
