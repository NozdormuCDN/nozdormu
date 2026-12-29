//! Object-safe 5-phase WAF inspection traits, profile-store staging protocol, and fail-closed
//! default engine.

use std::any::Any;
use std::net::SocketAddr;
use std::ops::Deref;
use std::sync::Arc;

use aws_lc_rs::digest::{Context, SHA256};
use http::{HeaderMap, Method, StatusCode, Uri, Version};
use nozdormu_proto::{SiteId, SiteWafBinding, WafProfileConfig, WafProfileId};

use crate::hooks::BoxFuture;
use crate::waf::audit::WafAuditSink;
use crate::waf::error::WafError;

/// Disruptive action requested by a WAF rule interruption.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WafInterruptionAction {
    /// Return an HTTP error status (`status`).
    Deny,
    /// Terminate the downstream connection immediately.
    Drop,
    /// Issue an HTTP redirect (`status` + `Location: data`).
    Redirect,
}

/// Interruption metadata emitted by Phase 1..4 inspection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WafInterruption {
    /// Triggered rule identifier.
    pub rule_id: u32,
    /// Disruptive action to take.
    pub action: WafInterruptionAction,
    /// HTTP status code associated with the interruption.
    pub status: u16,
    /// Optional action payload (e.g. redirect target URL).
    pub data: String,
}

/// Connection endpoint metadata supplied to WAF Phase 1.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WafConnInfo {
    /// Downstream client socket address.
    pub client_addr: SocketAddr,
    /// Edge listener local socket address.
    pub local_addr: SocketAddr,
}

/// Computes the deterministic SHA-256 content digest of a virtual directive bundle.
///
/// Entries are sorted by virtual path and framed with big-endian `u64` byte lengths so boundary
/// shifts between paths and payloads cannot collide.
#[must_use]
pub fn compute_bundle_sha256(bundle: &[(String, Vec<u8>)]) -> [u8; 32] {
    let mut entries: Vec<(&str, &[u8])> = bundle
        .iter()
        .map(|(path, bytes)| (path.as_str(), bytes.as_slice()))
        .collect();
    entries.sort_unstable_by_key(|(path, _)| *path);

    let mut ctx = Context::new(&SHA256);
    for (path, bytes) in entries {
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

/// Object-safe per-request 5-phase WAF inspection session (analogous to Pingora's per-request
/// filter context).
pub trait WafSession: Send + Sync + std::fmt::Debug {
    /// Phase 1: evaluates connection metadata, request line, and request headers.
    fn eval_phase1(
        &mut self,
        conn: WafConnInfo,
        uri: &Uri,
        method: &Method,
        version: Version,
        headers: &HeaderMap,
    ) -> Option<WafInterruption>;

    /// Zero-`HeaderMap`, zero-IP-format Phase 1 evaluation fed directly from pre-sliced bytes.
    #[allow(clippy::too_many_arguments)]
    fn eval_phase1_raw(
        &mut self,
        client_ip: &str,
        client_port: u16,
        server_ip: &str,
        server_port: u16,
        uri: &[u8],
        method: &[u8],
        http_version: &[u8],
        headers: &[(&[u8], &[u8])],
    ) -> Option<WafInterruption>;

    /// Pre-reserves request body buffer capacity (capped by the profile's body limit).
    fn reserve_request_body(&mut self, _hint: usize) {}

    /// Returns `true` when Phase 2 request body inspection is enabled for this session.
    fn is_request_body_accessible(&self) -> bool;

    /// Returns the configured request body inspection limit in bytes.
    fn request_body_limit(&self) -> usize;

    /// Returns `true` when bodies exceeding [`Self::request_body_limit`] must be rejected (`413`)
    /// rather than partially inspected.
    fn request_body_reject_on_limit(&self) -> bool;

    /// Phase 2 (streaming chunk): feeds a request body chunk into the WAF engine.
    ///
    /// # Errors
    ///
    /// Returns [`WafError::Body`] if body inspection fails.
    fn write_request_body(
        &mut self,
        chunk: &[u8],
    ) -> Result<(Option<WafInterruption>, usize), WafError>;

    /// Phase 2 (finalize): evaluates Phase 2 rules against request URI args and accumulated body.
    ///
    /// # Errors
    ///
    /// Returns [`WafError::Body`] if body inspection fails.
    fn process_request_body(&mut self) -> Result<Option<WafInterruption>, WafError>;

    /// Phase 2 (single-copy chunks): evaluates Phase 2 rules directly against buffered slices.
    ///
    /// # Errors
    ///
    /// Returns [`WafError::Body`] if body inspection fails.
    fn process_request_body_chunks(
        &mut self,
        chunks: &[&[u8]],
    ) -> Result<Option<WafInterruption>, WafError>;

    /// Phase 3: evaluates upstream response status, HTTP version, and headers.
    ///
    /// Callers skip Phase 3/4 on edge cache hits.
    fn eval_phase3(
        &mut self,
        status: StatusCode,
        version: Version,
        headers: &HeaderMap,
    ) -> Option<WafInterruption>;

    /// Returns `true` only when response body inspection is enabled AND the response MIME matches.
    fn is_response_body_processable(&self) -> bool;

    /// Returns the configured response body inspection limit in bytes.
    fn response_body_limit(&self) -> usize;

    /// Phase 4 (streaming chunk): feeds a response body chunk when processable.
    ///
    /// # Errors
    ///
    /// Returns [`WafError::Body`] if response body inspection fails.
    fn write_response_body(
        &mut self,
        chunk: &[u8],
    ) -> Result<(Option<WafInterruption>, usize), WafError>;

    /// Phase 4 (finalize): evaluates Phase 4 rules against response metadata and body.
    ///
    /// # Errors
    ///
    /// Returns [`WafError::Body`] if response body inspection fails.
    fn process_response_body(&mut self) -> Result<Option<WafInterruption>, WafError>;

    /// Returns `true` if any Phase 1..4 rule interrupted the session.
    fn is_interrupted(&self) -> bool;

    /// Returns `true` if a rule matched in `DetectionOnly` or logging mode.
    fn has_detection_match(&self) -> bool;

    /// Phase 5: finalizes rule logging and emits OCSF (`class_uid: 4002`) events if configured.
    ///
    /// Must be idempotent.
    fn finish_logging(&mut self);
}

/// Connection-cacheable handle for strictly inbound-only WAF profiles.
///
/// Eliminates per-request store lookups and exemption-overlay resolution on keep-alive
/// connections inside the direct HTTP/1.1 fast path.
pub trait InboundWafFastHandle: Send + Sync + std::fmt::Debug {
    /// Begins a fresh per-request [`WafSession`] from the cached profile and exemption overlay.
    fn begin_session(&self) -> Box<dyn WafSession>;
}

/// Staged profile mutation batch compiled off-path before atomic [`WafProfileStore::publish`].
pub trait StagedWafStore: Send + Sync {
    /// Replaces staged profiles with `profiles` asynchronously.
    fn reload_profiles(
        &mut self,
        profiles: Vec<WafProfileConfig>,
    ) -> BoxFuture<'_, Result<(), WafError>>;

    /// Replaces staged profiles with `profiles` synchronously.
    ///
    /// # Errors
    ///
    /// Returns [`WafError`] if profile compilation fails or no WAF engine is available.
    fn reload_profiles_sync(&mut self, profiles: &[WafProfileConfig]) -> Result<(), WafError>;

    /// Compiles and inserts or updates a single profile in the staged batch.
    fn upsert_profile(&mut self, profile: WafProfileConfig) -> BoxFuture<'_, Result<(), WafError>>;

    /// Removes a profile identifier from the staged batch, returning `true` if it was present.
    fn remove_profile(&mut self, id: &WafProfileId) -> bool;

    /// Downcasts this staged batch back into the owning [`WafProfileStore`]'s concrete type.
    fn into_any(self: Box<Self>) -> Box<dyn Any + Send + Sync>;
}

/// Shared, thread-safe compiled WAF profile store backing both request sessions and atomic
/// control-plane/file-watch reloads.
pub trait WafProfileStore: Send + Sync + std::fmt::Debug {
    /// Short name identifying the backing engine implementation (e.g. `"zephrys"`, `"mock"`).
    fn engine_name(&self) -> &'static str;

    /// Returns `true` when backed by a real or test WAF engine, `false` for the fail-closed
    /// unsupported stub.
    fn is_available(&self) -> bool {
        true
    }

    /// Monotonic configuration epoch incremented on every profile publication or removal.
    fn epoch(&self) -> u64;

    /// Number of unique compiled rule instances currently resident (after content deduplication).
    fn unique_compiled_count(&self) -> usize {
        0
    }

    /// Returns `true` when `id` resolves to a loaded or built-in profile.
    fn has_profile(&self, id: &WafProfileId) -> bool;

    /// Returns `true` when `a` and `b` share the exact same underlying compiled rule instance.
    fn shares_compiled_instance(&self, _a: &WafProfileId, _b: &WafProfileId) -> bool {
        false
    }

    /// Returns `true` when `id` resolves to a strictly inbound-only profile (no Phase 3/4 rules
    /// and `SecResponseBodyAccess Off`).
    fn is_inbound_only_profile(&self, id: &WafProfileId) -> bool;

    /// Clones current profile bindings into an isolated [`StagedWafStore`] for off-path updates.
    fn stage(&self) -> Box<dyn StagedWafStore>;

    /// Atomically publishes a previously staged mutation batch produced by [`Self::stage`].
    ///
    /// # Errors
    ///
    /// Returns [`WafError`] if `staged` did not originate from a compatible store implementation.
    fn publish(&self, staged: Box<dyn StagedWafStore>) -> Result<(), WafError>;

    /// Begins a per-request [`WafSession`] for `site_id` using `binding`, or returns `None` when
    /// WAF is `Off` or the profile is absent.
    fn begin_session(
        &self,
        site_id: &SiteId,
        binding: &SiteWafBinding,
        sink: Arc<dyn WafAuditSink>,
    ) -> Option<Box<dyn WafSession>>;

    /// Resolves a connection-cacheable [`InboundWafFastHandle`] for strictly inbound-only sites.
    fn resolve_inbound_fast_handle(
        &self,
        site_id: &SiteId,
        binding: &SiteWafBinding,
        sink: Arc<dyn WafAuditSink>,
    ) -> Option<Arc<dyn InboundWafFastHandle>>;
}

/// `Sized`, cheaply cloneable handle wrapping a shared [`WafProfileStore`].
#[derive(Clone, Debug)]
pub struct WafStore(Arc<dyn WafProfileStore>);

impl WafStore {
    /// Wraps any [`WafProfileStore`] implementation inside a [`WafStore`] handle.
    #[must_use]
    pub fn new(store: Arc<dyn WafProfileStore>) -> Self {
        Self(store)
    }

    /// Returns a fail-closed stub store used when no [`WafEngine`] is registered.
    #[must_use]
    pub fn unsupported() -> Self {
        Self(Arc::new(UnsupportedWafStore))
    }

    /// Replaces all profiles synchronously via `stage()` -> `reload_profiles_sync()` -> `publish()`.
    ///
    /// # Errors
    ///
    /// Returns [`WafError`] if compilation fails or no WAF engine is available.
    pub fn reload_profiles_sync(&self, profiles: &[WafProfileConfig]) -> Result<(), WafError> {
        let mut staged = self.0.stage();
        staged.reload_profiles_sync(profiles)?;
        self.0.publish(staged)
    }

    /// Replaces all profiles asynchronously via `stage()` -> `reload_profiles()` -> `publish()`.
    ///
    /// # Errors
    ///
    /// Returns [`WafError`] if compilation fails or no WAF engine is available.
    pub async fn reload_profiles(&self, profiles: Vec<WafProfileConfig>) -> Result<(), WafError> {
        let mut staged = self.0.stage();
        staged.reload_profiles(profiles).await?;
        self.0.publish(staged)
    }

    /// Compiles and publishes a single profile asynchronously.
    ///
    /// # Errors
    ///
    /// Returns [`WafError`] if compilation fails or no WAF engine is available.
    pub async fn upsert_profile(&self, profile: WafProfileConfig) -> Result<(), WafError> {
        let mut staged = self.0.stage();
        staged.upsert_profile(profile).await?;
        self.0.publish(staged)
    }

    /// Removes a profile by identifier and publishes the updated store.
    ///
    /// # Errors
    ///
    /// Returns [`WafError`] if publication fails.
    pub fn remove_profile(&self, id: &WafProfileId) -> Result<bool, WafError> {
        let mut staged = self.0.stage();
        let removed = staged.remove_profile(id);
        if removed {
            self.0.publish(staged)?;
        }
        Ok(removed)
    }
}

impl Deref for WafStore {
    type Target = dyn WafProfileStore;

    fn deref(&self) -> &Self::Target {
        &*self.0
    }
}

/// Factory trait injected into `nozdormu-edge` by downstream distributions (e.g. `nozdormu-pro`)
/// to supply a concrete WAF engine without coupling the open-source workspace to proprietary crates.
pub trait WafEngine: Send + Sync + std::fmt::Debug {
    /// Human-readable engine name (e.g. `"zephrys"`, `"unsupported"`, `"mock"`).
    fn name(&self) -> &'static str;

    /// Returns `true` when this engine can compile and execute WAF policies.
    fn is_available(&self) -> bool;

    /// Creates an empty [`WafStore`] owned by this engine.
    ///
    /// # Errors
    ///
    /// Returns [`WafError`] if engine initialization fails.
    fn create_store(&self) -> Result<WafStore, WafError>;
}

/// Default open-source [`WafEngine`] that performs zero allocations when WAF is `Off` and fails
/// closed with [`WafError::EngineUnavailable`] whenever WAF activation or profile loading is
/// requested.
#[derive(Debug, Default)]
pub struct UnsupportedWafEngine;

impl WafEngine for UnsupportedWafEngine {
    fn name(&self) -> &'static str {
        "unsupported"
    }

    fn is_available(&self) -> bool {
        false
    }

    fn create_store(&self) -> Result<WafStore, WafError> {
        Ok(WafStore::unsupported())
    }
}

#[derive(Debug, Default)]
struct UnsupportedWafStore;

#[derive(Debug, Default)]
struct UnsupportedStagedStore;

impl StagedWafStore for UnsupportedStagedStore {
    fn reload_profiles(
        &mut self,
        profiles: Vec<WafProfileConfig>,
    ) -> BoxFuture<'_, Result<(), WafError>> {
        Box::pin(async move {
            if profiles.is_empty() {
                Ok(())
            } else {
                Err(WafError::EngineUnavailable(format!(
                    "received {} WAF profile(s)",
                    profiles.len()
                )))
            }
        })
    }

    fn reload_profiles_sync(&mut self, profiles: &[WafProfileConfig]) -> Result<(), WafError> {
        if profiles.is_empty() {
            Ok(())
        } else {
            Err(WafError::EngineUnavailable(format!(
                "received {} WAF profile(s)",
                profiles.len()
            )))
        }
    }

    fn upsert_profile(&mut self, profile: WafProfileConfig) -> BoxFuture<'_, Result<(), WafError>> {
        Box::pin(async move {
            Err(WafError::EngineUnavailable(format!(
                "cannot load WAF profile `{}`",
                profile.id
            )))
        })
    }

    fn remove_profile(&mut self, _id: &WafProfileId) -> bool {
        false
    }

    fn into_any(self: Box<Self>) -> Box<dyn Any + Send + Sync> {
        self
    }
}

impl WafProfileStore for UnsupportedWafStore {
    fn engine_name(&self) -> &'static str {
        "unsupported"
    }

    fn is_available(&self) -> bool {
        false
    }

    fn epoch(&self) -> u64 {
        0
    }

    fn has_profile(&self, _id: &WafProfileId) -> bool {
        false
    }

    fn is_inbound_only_profile(&self, _id: &WafProfileId) -> bool {
        false
    }

    fn stage(&self) -> Box<dyn StagedWafStore> {
        Box::new(UnsupportedStagedStore)
    }

    fn publish(&self, _staged: Box<dyn StagedWafStore>) -> Result<(), WafError> {
        Ok(())
    }

    fn begin_session(
        &self,
        _site_id: &SiteId,
        _binding: &SiteWafBinding,
        _sink: Arc<dyn WafAuditSink>,
    ) -> Option<Box<dyn WafSession>> {
        None
    }

    fn resolve_inbound_fast_handle(
        &self,
        _site_id: &SiteId,
        _binding: &SiteWafBinding,
        _sink: Arc<dyn WafAuditSink>,
    ) -> Option<Arc<dyn InboundWafFastHandle>> {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compute_bundle_sha256_is_order_independent_and_framing_safe() {
        let b1 = vec![
            ("/b.conf".to_owned(), b"two".to_vec()),
            ("/a.conf".to_owned(), b"one".to_vec()),
        ];
        let b2 = vec![
            ("/a.conf".to_owned(), b"one".to_vec()),
            ("/b.conf".to_owned(), b"two".to_vec()),
        ];
        assert_eq!(compute_bundle_sha256(&b1), compute_bundle_sha256(&b2));

        let c1 = vec![("/ab".to_owned(), b"c".to_vec())];
        let c2 = vec![("/a".to_owned(), b"bc".to_vec())];
        assert_ne!(compute_bundle_sha256(&c1), compute_bundle_sha256(&c2));
    }

    #[tokio::test]
    async fn unsupported_engine_fails_closed_on_profiles() {
        let engine = UnsupportedWafEngine;
        assert!(!engine.is_available());
        let store = engine.create_store().unwrap_or_else(|_| unreachable!());
        assert!(!store.is_available());
        assert!(store.reload_profiles_sync(&[]).is_ok());

        let profile = WafProfileConfig {
            id: WafProfileId::new("p1"),
            tenant_id: None,
            content_sha256: [0u8; 32],
            directives_bundle: vec![("/waf.conf".to_owned(), b"SecRuleEngine On".to_vec())],
        };
        assert!(matches!(
            store.reload_profiles_sync(std::slice::from_ref(&profile)),
            Err(WafError::EngineUnavailable(_))
        ));
        assert!(matches!(
            store.upsert_profile(profile).await,
            Err(WafError::EngineUnavailable(_))
        ));
    }
}
