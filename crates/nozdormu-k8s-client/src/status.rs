//! `observedGeneration` + SHA-256 `Status` diff suppressor preventing redundant `APIServer` status patches.

use std::collections::HashMap;

use aws_lc_rs::digest::{SHA256, digest};

/// Tracks the last-written `(observed_generation, payload_sha256)` per resource path.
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

    /// Removes cached status tracking for a deleted resource.
    pub fn forget(&mut self, resource_key: &str) {
        self.seen.remove(resource_key);
    }
}
