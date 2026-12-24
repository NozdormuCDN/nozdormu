//! Strict cross-namespace `ReferenceGrant` authorization index.

use std::collections::HashMap;

use crate::models::{ReferenceGrant, ReferenceGrantFrom, ReferenceGrantTo};

type GrantRule = (Vec<ReferenceGrantFrom>, Vec<ReferenceGrantTo>);

/// Compiled lookup index of Gateway API `ReferenceGrant` rules keyed by target namespace.
#[derive(Debug, Default)]
pub struct ReferenceGrantIndex {
    by_target_ns: HashMap<String, Vec<GrantRule>>,
}

impl ReferenceGrantIndex {
    /// Builds a [`ReferenceGrantIndex`] from all watched `ReferenceGrant` objects.
    #[must_use]
    pub fn from_grants(grants: &[ReferenceGrant]) -> Self {
        let mut by_target_ns: HashMap<String, Vec<GrantRule>> = HashMap::new();
        for g in grants {
            let ns = g.metadata.namespace.as_deref().unwrap_or("default");
            by_target_ns
                .entry(ns.to_owned())
                .or_default()
                .push((g.spec.from.clone(), g.spec.to.clone()));
        }
        Self { by_target_ns }
    }

    /// Returns `true` if a resource in `from_ns` may reference `(to_group, to_kind, to_name)` in
    /// `to_ns`. Same-namespace references are always permitted.
    #[must_use]
    #[allow(clippy::too_many_arguments)]
    pub fn is_allowed(
        &self,
        from_group: &str,
        from_kind: &str,
        from_ns: &str,
        to_group: &str,
        to_kind: &str,
        to_ns: &str,
        to_name: &str,
    ) -> bool {
        if from_ns == to_ns {
            return true;
        }
        let Some(entries) = self.by_target_ns.get(to_ns) else {
            return false;
        };
        entries.iter().any(|(from_list, to_list)| {
            let from_ok = from_list
                .iter()
                .any(|f| f.group == from_group && f.kind == from_kind && f.namespace == from_ns);
            let to_ok = to_list.iter().any(|t| {
                t.group == to_group
                    && t.kind == to_kind
                    && t.name
                        .as_deref()
                        .is_none_or(|n| n.is_empty() || n == to_name)
            });
            from_ok && to_ok
        })
    }
}
