//! Content-hashed (`[u8; 32]` SHA-256) shared `zephrys::HotReloadableWaf` profile pool with
//! deduplicated `tokio::task::spawn_blocking` background compilation.

use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use arc_swap::ArcSwap;
use aws_lc_rs::digest::{Context, SHA256};
use nozdormu_proto::{WafProfileConfig, WafProfileId};
use parking_lot::{Mutex, RwLock};
use tokio::sync::watch;
use zephrys::{CompiledExemptionOverlay, HotReloadableWaf, MemoryFs, Waf, WafBuilder};

use crate::error::WafError;

type CompileSlotRx = watch::Receiver<Option<Result<Arc<HotReloadableWaf>, String>>>;

enum UpsertAction {
    Hit(Arc<HotReloadableWaf>),
    Join(CompileSlotRx),
    Compile(watch::Sender<Option<Result<Arc<HotReloadableWaf>, String>>>),
}

#[derive(Default)]
struct PoolInner {
    by_sha: HashMap<[u8; 32], (Arc<HotReloadableWaf>, bool)>,
    by_id: HashMap<WafProfileId, [u8; 32]>,
    inflight: HashMap<[u8; 32], CompileSlotRx>,
}

type OverlayCacheKey = (WafProfileId, Vec<u32>, Vec<(u32, u32)>, Vec<String>);

/// Shared, content-addressed pool of compiled [`HotReloadableWaf`] instances.
///
/// Two [`WafProfileConfig`] entries with identical `content_sha256` share the exact same
/// `Arc<HotReloadableWaf>` in memory without redundant CRS compilation, and concurrent compile
/// requests for the same SHA-256 digest coalesce onto a single `spawn_blocking` task.
pub struct WafProfilePool {
    epoch: AtomicU64,
    state: Mutex<PoolInner>,
    snapshot: ArcSwap<HashMap<WafProfileId, (Arc<HotReloadableWaf>, bool)>>,
    overlay_cache: RwLock<HashMap<OverlayCacheKey, Arc<CompiledExemptionOverlay>>>,
}

impl std::fmt::Debug for WafProfilePool {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let state = self.state.lock();
        f.debug_struct("WafProfilePool")
            .field("unique_compiled_profiles", &state.by_sha.len())
            .field("registered_profile_ids", &state.by_id.len())
            .finish_non_exhaustive()
    }
}

impl Default for WafProfilePool {
    fn default() -> Self {
        Self::new()
    }
}

impl WafProfilePool {
    /// Creates an empty [`WafProfilePool`].
    #[must_use]
    pub fn new() -> Self {
        Self {
            epoch: AtomicU64::new(0),
            state: Mutex::new(PoolInner::default()),
            snapshot: ArcSwap::from_pointee(HashMap::new()),
            overlay_cache: RwLock::new(HashMap::new()),
        }
    }

    /// Monotonic configuration epoch incremented on every profile publication or removal.
    #[must_use]
    pub fn epoch(&self) -> u64 {
        self.epoch.load(Ordering::Acquire)
    }

    /// Stages profile bindings, sharing compiled instances but not compilation jobs.
    #[must_use]
    pub fn staged_copy(&self) -> Self {
        let state = self.state.lock();
        Self {
            epoch: AtomicU64::new(self.epoch.load(Ordering::Acquire)),
            state: Mutex::new(PoolInner {
                by_sha: state.by_sha.clone(),
                by_id: state.by_id.clone(),
                inflight: HashMap::new(),
            }),
            snapshot: ArcSwap::from(self.snapshot.load_full()),
            overlay_cache: RwLock::new(HashMap::new()),
        }
    }

    /// Publishes prepared bindings. The caller serializes configuration writers.
    pub fn publish(&self, staged: Self) {
        let next = staged.state.into_inner();
        let mut state = self.state.lock();
        state.by_sha = next.by_sha;
        state.by_id = next.by_id;
        self.snapshot.store(staged.snapshot.into_inner());
        self.overlay_cache.write().clear();
        self.epoch.fetch_add(1, Ordering::Release);
    }

    /// Returns `true` when `id` resolves to a strictly inbound-only WAF profile
    /// (`SecResponseBodyAccess Off` and no Phase 3/4 response rules).
    #[must_use]
    pub fn is_inbound_only_profile(&self, id: &WafProfileId) -> bool {
        let guard = self.snapshot.load();
        if let Some((_, inbound_only)) = guard.get(id) {
            return *inbound_only;
        }
        drop(guard);
        crate::builtin::is_builtin_profile(id.as_str())
    }

    /// Lock-free lookup of a compiled [`HotReloadableWaf`] by [`WafProfileId`], falling back to
    /// built-in profiles (e.g. `zephrys-fast-semantic`) when not explicitly overridden.
    #[must_use]
    pub fn get(&self, id: &WafProfileId) -> Option<Arc<HotReloadableWaf>> {
        self.snapshot
            .load()
            .get(id)
            .map(|(waf, _)| Arc::clone(waf))
            .or_else(|| crate::builtin::get_builtin_profile(id.as_str()))
    }

    pub(crate) fn with_profile<R>(
        &self,
        id: &WafProfileId,
        f: impl FnOnce(&HotReloadableWaf) -> R,
    ) -> Option<R> {
        let guard = self.snapshot.load();
        if let Some((waf, _)) = guard.get(id) {
            return Some(f(waf));
        }
        drop(guard);
        crate::builtin::get_builtin_profile(id.as_str()).map(|waf| f(&waf))
    }

    pub(crate) fn get_or_compile_overlay(
        &self,
        profile_id: &WafProfileId,
        waf: &HotReloadableWaf,
        disabled_ids: &[u32],
        disabled_ranges: &[(u32, u32)],
        disabled_tags: &[String],
    ) -> Arc<CompiledExemptionOverlay> {
        {
            let guard = self.overlay_cache.read();
            if let Some((_, existing)) = guard.iter().find(|(k, _)| {
                &k.0 == profile_id
                    && k.1.as_slice() == disabled_ids
                    && k.2.as_slice() == disabled_ranges
                    && k.3.as_slice() == disabled_tags
            }) {
                return Arc::clone(existing);
            }
        }
        let compiled = waf.compile_exemption_overlay(disabled_ids, disabled_ranges, disabled_tags);
        let key = (
            profile_id.clone(),
            disabled_ids.to_vec(),
            disabled_ranges.to_vec(),
            disabled_tags.to_vec(),
        );
        let mut guard = self.overlay_cache.write();
        Arc::clone(guard.entry(key).or_insert(compiled))
    }

    /// Returns the number of distinct compiled WAF instances deduplicated by SHA-256.
    #[must_use]
    pub fn unique_compiled_count(&self) -> usize {
        self.state.lock().by_sha.len()
    }

    /// Returns the number of registered [`WafProfileId`] bindings.
    #[must_use]
    pub fn registered_id_count(&self) -> usize {
        self.state.lock().by_id.len()
    }

    /// Compiles (or reuses an existing content-hashed instance) and registers `config`
    /// asynchronously via `tokio::task::spawn_blocking`.
    ///
    /// Concurrent callers requesting the same `content_sha256` coalesce onto a single blocking
    /// compilation job.
    ///
    /// # Errors
    ///
    /// Returns [`WafError`] if `SecLang` parsing/compilation or the blocking task fails.
    pub async fn upsert_profile(
        &self,
        config: WafProfileConfig,
    ) -> Result<Arc<HotReloadableWaf>, WafError> {
        let sha = effective_sha256(&config);

        let action = {
            let mut guard = self.state.lock();
            if let Some((existing, _)) = guard.by_sha.get(&sha) {
                let existing = Arc::clone(existing);
                guard.by_id.insert(config.id.clone(), sha);
                self.publish_snapshot_locked(&guard);
                UpsertAction::Hit(existing)
            } else if let Some(rx) = guard.inflight.get(&sha).cloned() {
                UpsertAction::Join(rx)
            } else {
                let (tx, rx) = watch::channel(None);
                guard.inflight.insert(sha, rx);
                UpsertAction::Compile(tx)
            }
        };

        match action {
            UpsertAction::Hit(waf) => Ok(waf),
            UpsertAction::Join(mut rx) => loop {
                if let Some(result) = rx.borrow_and_update().clone() {
                    return match result {
                        Ok(waf) => {
                            let inbound_only =
                                !bundle_has_response_phase_rules(&config.directives_bundle);
                            let mut guard = self.state.lock();
                            guard
                                .by_sha
                                .entry(sha)
                                .or_insert_with(|| (Arc::clone(&waf), inbound_only));
                            guard.by_id.insert(config.id, sha);
                            self.publish_snapshot_locked(&guard);
                            Ok(waf)
                        }
                        Err(reason) => Err(WafError::Compile {
                            profile_id: config.id.as_str().to_owned(),
                            reason,
                        }),
                    };
                }
                if rx.changed().await.is_err() {
                    return Err(WafError::TaskJoin {
                        profile_id: config.id.as_str().to_owned(),
                        reason: "inflight compile channel closed unexpectedly".to_owned(),
                    });
                }
            },
            UpsertAction::Compile(tx) => {
                let profile_id_str = config.id.as_str().to_owned();
                let bundle = config.directives_bundle;
                let join_res = tokio::task::spawn_blocking(move || {
                    let has_resp_rules = bundle_has_response_phase_rules(&bundle);
                    let waf = compile_waf_from_bundle(&bundle)?;
                    let inbound_only = !waf.settings().response_body_access && !has_resp_rules;
                    Ok::<_, String>((waf, inbound_only))
                })
                .await;

                match join_res {
                    Ok(Ok((waf, inbound_only))) => {
                        let mut guard = self.state.lock();
                        guard.inflight.remove(&sha);
                        let arc = Arc::new(HotReloadableWaf::new(waf));
                        let (shared, _) = guard
                            .by_sha
                            .entry(sha)
                            .or_insert_with(|| (Arc::clone(&arc), inbound_only))
                            .clone();
                        guard.by_id.insert(config.id, sha);
                        self.publish_snapshot_locked(&guard);
                        let _ = tx.send(Some(Ok(Arc::clone(&shared))));
                        Ok(shared)
                    }
                    Ok(Err(reason)) => {
                        {
                            let mut guard = self.state.lock();
                            guard.inflight.remove(&sha);
                        }
                        let _ = tx.send(Some(Err(reason.clone())));
                        Err(WafError::Compile {
                            profile_id: profile_id_str,
                            reason,
                        })
                    }
                    Err(join_err) => {
                        {
                            let mut guard = self.state.lock();
                            guard.inflight.remove(&sha);
                        }
                        let reason = join_err.to_string();
                        let _ = tx.send(Some(Err(reason.clone())));
                        Err(WafError::TaskJoin {
                            profile_id: profile_id_str,
                            reason,
                        })
                    }
                }
            }
        }
    }

    /// Synchronously compiles (or reuses an existing content-hashed instance) and registers
    /// `config`. Intended for pre-listener standalone initialization.
    ///
    /// # Errors
    ///
    /// Returns [`WafError::Compile`] if `SecLang` parsing/compilation fails.
    pub fn upsert_profile_sync(
        &self,
        config: &WafProfileConfig,
    ) -> Result<Arc<HotReloadableWaf>, WafError> {
        let sha = effective_sha256(config);
        {
            let mut guard = self.state.lock();
            if let Some((existing, _)) = guard.by_sha.get(&sha) {
                let existing = Arc::clone(existing);
                guard.by_id.insert(config.id.clone(), sha);
                self.publish_snapshot_locked(&guard);
                return Ok(existing);
            }
        }

        let has_resp_rules = bundle_has_response_phase_rules(&config.directives_bundle);
        let waf = compile_waf_from_bundle(&config.directives_bundle).map_err(|reason| {
            WafError::Compile {
                profile_id: config.id.as_str().to_owned(),
                reason,
            }
        })?;
        let inbound_only = !waf.settings().response_body_access && !has_resp_rules;
        let arc = Arc::new(HotReloadableWaf::new(waf));
        let mut guard = self.state.lock();
        let (shared, _) = guard
            .by_sha
            .entry(sha)
            .or_insert_with(|| (Arc::clone(&arc), inbound_only))
            .clone();
        guard.by_id.insert(config.id.clone(), sha);
        self.publish_snapshot_locked(&guard);
        Ok(shared)
    }

    /// Replaces the entire profile set synchronously (used during initial cluster snapshot load).
    ///
    /// # Errors
    ///
    /// Returns [`WafError`] on the first profile that fails compilation.
    pub fn reload_profiles_sync(&self, profiles: &[WafProfileConfig]) -> Result<(), WafError> {
        for profile in profiles {
            let _ = self.upsert_profile_sync(profile)?;
        }
        let wanted: std::collections::HashSet<&WafProfileId> =
            profiles.iter().map(|p| &p.id).collect();
        let mut guard = self.state.lock();
        guard.by_id.retain(|id, _| wanted.contains(id));
        gc_unreferenced_sha(&mut guard);
        self.publish_snapshot_locked(&guard);
        Ok(())
    }

    /// Replaces the entire profile set asynchronously via `spawn_blocking`.
    ///
    /// # Errors
    ///
    /// Returns [`WafError`] if any profile fails compilation.
    pub async fn reload_profiles(&self, profiles: Vec<WafProfileConfig>) -> Result<(), WafError> {
        let wanted: std::collections::HashSet<WafProfileId> =
            profiles.iter().map(|p| p.id.clone()).collect();
        for profile in profiles {
            let _ = self.upsert_profile(profile).await?;
        }
        let mut guard = self.state.lock();
        guard.by_id.retain(|id, _| wanted.contains(id));
        gc_unreferenced_sha(&mut guard);
        self.publish_snapshot_locked(&guard);
        Ok(())
    }

    /// Removes a [`WafProfileId`] and garbage-collects unreferenced compiled SHA-256 entries.
    pub fn remove_profile(&self, id: &WafProfileId) {
        let mut guard = self.state.lock();
        if guard.by_id.remove(id).is_some() {
            gc_unreferenced_sha(&mut guard);
            self.publish_snapshot_locked(&guard);
        }
    }

    fn publish_snapshot_locked(&self, guard: &PoolInner) {
        let mut next = HashMap::with_capacity(guard.by_id.len());
        for (id, sha) in &guard.by_id {
            if let Some((waf, inbound_only)) = guard.by_sha.get(sha) {
                next.insert(id.clone(), (Arc::clone(waf), *inbound_only));
            }
        }
        self.snapshot.store(Arc::new(next));
        self.overlay_cache.write().clear();
        self.epoch.fetch_add(1, Ordering::Release);
    }
}

/// Computes the canonical SHA-256 digest of a `directives_bundle` using `aws-lc-rs`.
#[must_use]
pub fn compute_bundle_sha256(bundle: &[(String, Vec<u8>)]) -> [u8; 32] {
    let mut ctx = Context::new(&SHA256);
    for (path, bytes) in bundle {
        ctx.update(&(path.len() as u64).to_be_bytes());
        ctx.update(path.as_bytes());
        ctx.update(&(bytes.len() as u64).to_be_bytes());
        ctx.update(bytes);
    }
    let digest = ctx.finish();
    let mut out = [0u8; 32];
    out.copy_from_slice(digest.as_ref());
    out
}

fn effective_sha256(config: &WafProfileConfig) -> [u8; 32] {
    if config.content_sha256 == [0u8; 32] {
        compute_bundle_sha256(&config.directives_bundle)
    } else {
        config.content_sha256
    }
}

fn gc_unreferenced_sha(guard: &mut PoolInner) {
    let referenced: std::collections::HashSet<[u8; 32]> = guard.by_id.values().copied().collect();
    guard.by_sha.retain(|sha, _| referenced.contains(sha));
}

fn contains_ascii_ci(haystack: &[u8], needle_lower: &[u8]) -> bool {
    if needle_lower.is_empty() || haystack.len() < needle_lower.len() {
        return false;
    }
    haystack
        .windows(needle_lower.len())
        .any(|w| w.eq_ignore_ascii_case(needle_lower))
}

fn bundle_has_response_phase_rules(bundle: &[(String, Vec<u8>)]) -> bool {
    const MARKERS: &[&[u8]] = &[
        b"phase:3",
        b"phase:4",
        b"phase:'3'",
        b"phase:'4'",
        b"phase:\"3\"",
        b"phase:\"4\"",
        b"phase:response",
        b"secresponsebodyaccess",
        b"ctl:responsebodyaccess",
    ];
    for (_, bytes) in bundle {
        for line in bytes.split(|&b| b == b'\n') {
            let trimmed = line.trim_ascii_start();
            if trimmed.is_empty() || trimmed.starts_with(b"#") {
                continue;
            }
            if MARKERS.iter().any(|m| contains_ascii_ci(trimmed, m)) {
                return true;
            }
        }
    }
    false
}

fn compile_waf_from_bundle(bundle: &[(String, Vec<u8>)]) -> Result<Waf, String> {
    let mut mem_fs = MemoryFs::new();
    let mut conf_paths: Vec<&str> = Vec::new();
    let mut fallback_paths: Vec<&str> = Vec::new();

    for (path, bytes) in bundle {
        mem_fs.insert(path.as_str(), bytes.as_slice());
        let ext = std::path::Path::new(path).extension();
        if ext.is_some_and(|e| e.eq_ignore_ascii_case("conf")) {
            conf_paths.push(path.as_str());
        } else if !ext.is_some_and(|e| {
            e.eq_ignore_ascii_case("data")
                || e.eq_ignore_ascii_case("txt")
                || e.eq_ignore_ascii_case("list")
        }) {
            fallback_paths.push(path.as_str());
        }
    }

    let mut builder = WafBuilder::with_vfs(Arc::new(mem_fs));
    let directive_paths = if conf_paths.is_empty() {
        fallback_paths
    } else {
        conf_paths
    };

    for path in directive_paths {
        builder
            .add_directives_file(path)
            .map_err(|err| err.to_string())?;
    }

    builder.build().map_err(|err| err.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn deduplicates_concurrent_and_cross_site_identical_bundles() {
        let pool = Arc::new(WafProfilePool::new());
        let bundle = vec![(
            "/rules.conf".to_owned(),
            b"SecRuleEngine On\nSecRule ARGS:q \"@streq bad\" \"id:101,phase:2,deny,status:403\""
                .to_vec(),
        )];
        let sha = compute_bundle_sha256(&bundle);

        let p1 = WafProfileConfig {
            id: WafProfileId::new("site-a-profile"),
            tenant_id: None,
            content_sha256: sha,
            directives_bundle: bundle.clone(),
        };
        let p2 = WafProfileConfig {
            id: WafProfileId::new("site-b-profile"),
            tenant_id: None,
            content_sha256: sha,
            directives_bundle: bundle,
        };

        let (r1, r2) = tokio::join!(pool.upsert_profile(p1), pool.upsert_profile(p2));
        let w1 = r1.unwrap();
        let w2 = r2.unwrap();
        assert!(Arc::ptr_eq(&w1, &w2));
        assert_eq!(pool.unique_compiled_count(), 1);
        assert_eq!(pool.registered_id_count(), 2);
    }

    #[test]
    fn classifies_inbound_only_profiles_and_bumps_epoch() {
        let pool = WafProfilePool::new();
        let e0 = pool.epoch();
        assert!(pool.is_inbound_only_profile(&WafProfileId::new(
            crate::builtin::BUILTIN_SEMANTIC_PROFILE_ID
        )));
        assert!(pool.is_inbound_only_profile(&WafProfileId::new(
            crate::builtin::BUILTIN_FAST_SEMANTIC_PROFILE_ID
        )));
        assert!(!pool.is_inbound_only_profile(&WafProfileId::new("nonexistent-custom")));

        let inbound_bundle = vec![(
            "/in.conf".to_owned(),
            b"SecRuleEngine On\nSecRequestBodyAccess On\nSecRule ARGS:q \"@streq bad\" \"id:201,phase:2,deny,status:403\"".to_vec(),
        )];
        let inbound_cfg = WafProfileConfig {
            id: WafProfileId::new("custom-inbound"),
            tenant_id: None,
            content_sha256: compute_bundle_sha256(&inbound_bundle),
            directives_bundle: inbound_bundle,
        };
        pool.upsert_profile_sync(&inbound_cfg).unwrap();
        let e1 = pool.epoch();
        assert!(e1 > e0);
        assert!(pool.is_inbound_only_profile(&inbound_cfg.id));

        let resp_phase_bundle = vec![(
            "/out.conf".to_owned(),
            b"SecRuleEngine On\nSecRule RESPONSE_STATUS \"@streq 500\" \"id:202,phase:3,deny,status:502\"".to_vec(),
        )];
        let resp_phase_cfg = WafProfileConfig {
            id: WafProfileId::new("custom-phase3"),
            tenant_id: None,
            content_sha256: compute_bundle_sha256(&resp_phase_bundle),
            directives_bundle: resp_phase_bundle,
        };
        pool.upsert_profile_sync(&resp_phase_cfg).unwrap();
        let e2 = pool.epoch();
        assert!(e2 > e1);
        assert!(!pool.is_inbound_only_profile(&resp_phase_cfg.id));

        let resp_body_bundle = vec![(
            "/outbody.conf".to_owned(),
            b"SecRuleEngine On\nSecResponseBodyAccess On\n".to_vec(),
        )];
        let resp_body_cfg = WafProfileConfig {
            id: WafProfileId::new("custom-respbody"),
            tenant_id: None,
            content_sha256: compute_bundle_sha256(&resp_body_bundle),
            directives_bundle: resp_body_bundle,
        };
        pool.upsert_profile_sync(&resp_body_cfg).unwrap();
        assert!(!pool.is_inbound_only_profile(&resp_body_cfg.id));

        pool.remove_profile(&resp_body_cfg.id);
        assert!(pool.epoch() > e2);
    }
}
