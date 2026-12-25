//! `observedGeneration` + SHA-256 `Status` diff suppressor preventing redundant `APIServer` status patches.

use std::collections::{HashMap, HashSet};

use aws_lc_rs::digest::{SHA256, digest};

/// Tracks the last-written `(observed_generation, payload_sha256)` per resource key.
#[derive(Debug, Default)]
pub struct StatusDeduplicator {
    seen: HashMap<String, (i64, [u8; 32])>,
}

impl StatusDeduplicator {
    /// Creates an empty [`StatusDeduplicator`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns `true` when the given `status_json` (for `observed_generation`) differs from the
    /// last recorded write and updates the cache.
    pub fn should_patch(
        &mut self,
        resource_key: &str,
        observed_generation: i64,
        status_json: &serde_json::Value,
    ) -> bool {
        let encoded = serde_json::to_vec(status_json).unwrap_or_default();
        let d = digest(&SHA256, &encoded);
        let mut sha = [0u8; 32];
        sha.copy_from_slice(d.as_ref());

        if self
            .seen
            .get(resource_key)
            .is_some_and(|&(prev_gen, prev_sha)| prev_gen == observed_generation && prev_sha == sha)
        {
            return false;
        }
        self.seen
            .insert(resource_key.to_owned(), (observed_generation, sha));
        true
    }

    /// Removes cached status tracking for a deleted or failed resource write.
    pub fn forget(&mut self, resource_key: &str) {
        self.seen.remove(resource_key);
    }

    /// Retains only entries present in `live_keys`, evicting deleted resources.
    pub fn retain_keys(&mut self, live_keys: &HashSet<String>) {
        self.seen.retain(|k, _| live_keys.contains(k));
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn uid_keyed_dedup_prevents_aba_and_evicts_stale_keys() {
        let mut dedup = StatusDeduplicator::new();
        let body = json!({ "status": { "parents": [] } });
        let path = "/apis/gateway.networking.k8s.io/v1/namespaces/ns/httproutes/r";
        let key_a = format!("{path}#uid-1");
        let key_b = format!("{path}#uid-2");

        assert!(dedup.should_patch(&key_a, 1, &body));
        assert!(!dedup.should_patch(&key_a, 1, &body));

        // Recreated object with same path & generation=1 but new UID MUST patch.
        assert!(dedup.should_patch(&key_b, 1, &body));

        // Forgetting a failed write forces retry on next reconcile.
        dedup.forget(&key_b);
        assert!(dedup.should_patch(&key_b, 1, &body));

        // Retain only live keys evicts deleted uid-1.
        let live = HashSet::from([key_b.clone()]);
        dedup.retain_keys(&live);
        assert!(dedup.should_patch(&key_a, 1, &body));
        assert!(!dedup.should_patch(&key_b, 1, &body));
    }
}
