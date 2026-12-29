//! Deterministic, lightweight mock [`WafEngine`] for open-source integration tests.
//!
//! This module is **never** registered by default in `nozdormu-edge`. Open-source gateway tests
//! opt in explicitly via `EdgeExtensions::new().with_waf_engine(Arc::new(MockWafEngine))` or
//! `ProxyPipeline::with_waf_store(...)` to exercise the full 5-phase proxy pipeline, 3-tier
//! request-body spooling, direct HTTP/1.1 fast path, content-hashed deduplication, per-site
//! exemption overlays, and Phase 5 OCSF emission without depending on proprietary `zephrys`.

use std::any::Any;
use std::collections::HashMap;
use std::fmt::Write as _;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use arc_swap::ArcSwap;
use dredge::{Block, Compiler, Database, Pattern, PatternFlags, ScanControl};
use http::{HeaderMap, Method, StatusCode, Uri, Version};
use nozdormu_proto::{SiteId, SiteWafBinding, WafMode, WafProfileConfig, WafProfileId};
use parking_lot::Mutex;

use crate::hooks::BoxFuture;
use crate::waf::audit::WafAuditSink;
use crate::waf::error::WafError;
use crate::waf::spi::{
    InboundWafFastHandle, StagedWafStore, WafConnInfo, WafEngine, WafInterruption,
    WafInterruptionAction, WafProfileStore, WafSession, WafStore, compute_bundle_sha256,
};

/// Preset profile ID recognized by [`MockWafEngine`] as an inbound-only semantic mock profile.
pub const MOCK_FAST_SEMANTIC_PROFILE_ID: &str = "zephrys-fast-semantic";

/// Alias accepted alongside [`MOCK_FAST_SEMANTIC_PROFILE_ID`].
pub const MOCK_FAST_SEMANTIC_ALIAS: &str = "builtin:fast-semantic";

/// Preset profile ID recognized by [`MockWafEngine`] as an inbound-only semantic mock profile.
pub const MOCK_SEMANTIC_PROFILE_ID: &str = "zephrys-semantic";

/// Alias accepted alongside [`MOCK_SEMANTIC_PROFILE_ID`].
pub const MOCK_SEMANTIC_ALIAS: &str = "builtin:semantic";

/// Additional K8s CRD preset ID recognized by [`MockWafEngine`].
pub const MOCK_SEMANTIC_V3_PROFILE_ID: &str = "zephrys-semantic-v3";

const DEFAULT_REQUEST_BODY_LIMIT: usize = 104_857_600;
const DEFAULT_RESPONSE_BODY_LIMIT: usize = 512 * 1024;
const STREAM_WINDOW_OVERLAP: usize = 4096;

const PRESET_FAST_SEMANTIC_CONF: &str = r#"
SecRuleEngine On
SecRequestBodyAccess On
SecRequestBodyLimit 104857600
SecRequestBodyLimitAction Reject
SecResponseBodyAccess Off
SecRule ARGS|REQUEST_URI|REQUEST_BODY "@rx (?i)(union\s+select|select\s+.+\s+from|or\s+1\s*=\s*1|<script)" "id:900100,phase:1,deny,status:403,log,tag:'sqli',msg:'mock fast semantic block'"
SecRule ARGS|REQUEST_BODY "@rx (?i)(union\s+select|select\s+.+\s+from|or\s+1\s*=\s*1|<script)" "id:900101,phase:2,deny,status:403,log,tag:'sqli',msg:'mock fast semantic body block'"
"#;

/// Test-only [`WafEngine`] supporting a minimal `SecRule` subset for exercising the proxy SPI.
#[derive(Debug, Default)]
pub struct MockWafEngine;

impl WafEngine for MockWafEngine {
    fn name(&self) -> &'static str {
        "mock"
    }

    fn is_available(&self) -> bool {
        true
    }

    fn create_store(&self) -> Result<WafStore, WafError> {
        Ok(WafStore::new(Arc::new(MockWafStore::new())))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum MockEngineMode {
    Off,
    DetectionOnly,
    On,
}

#[derive(Debug, Clone)]
enum MockVar {
    RequestUri,
    RequestUriRaw,
    RequestFilename,
    Args,
    ArgsGet,
    ArgsPost,
    ArgsNamed(String),
    RequestHeaders,
    RequestHeader(String),
    RequestBody,
    ResponseStatus,
    ResponseHeader(String),
    ResponseBody,
}

enum MockOp {
    Contains(String),
    StrEq(String),
    Pm(Vec<String>),
    Regex(Database<Block>),
}

impl std::fmt::Debug for MockOp {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Contains(s) => f.debug_tuple("Contains").field(s).finish(),
            Self::StrEq(s) => f.debug_tuple("StrEq").field(s).finish(),
            Self::Pm(v) => f.debug_tuple("Pm").field(v).finish(),
            Self::Regex(_) => f.debug_tuple("Regex").field(&"<dredge-db>").finish(),
        }
    }
}

impl MockOp {
    fn matches(&self, input: &str) -> bool {
        match self {
            Self::Contains(needle) => input.contains(needle.as_str()),
            Self::StrEq(expected) => input == expected.as_str(),
            Self::Pm(phrases) => phrases.iter().any(|p| input.contains(p.as_str())),
            Self::Regex(db) => {
                let mut scratch = db.alloc_scratch();
                let mut hit = false;
                nozdormu_edge_rules::dredge_scan_block(
                    db,
                    input.as_bytes(),
                    &mut scratch,
                    &mut |_| {
                        hit = true;
                        ScanControl::Terminate
                    },
                );
                hit
            }
        }
    }
}

#[derive(Debug)]
#[allow(clippy::struct_excessive_bools)]
struct MockRule {
    id: u32,
    phase: u8,
    vars: Vec<MockVar>,
    op: MockOp,
    lowercase: bool,
    action: Option<WafInterruptionAction>,
    status: u16,
    redirect_url: String,
    log: bool,
    audit_log: bool,
    no_audit_log: bool,
    tags: Vec<String>,
}

#[derive(Debug)]
#[allow(clippy::struct_excessive_bools)]
struct CompiledMockProfile {
    engine_mode: MockEngineMode,
    request_body_access: bool,
    request_body_limit: usize,
    reject_on_limit: bool,
    response_body_access: bool,
    response_body_limit: usize,
    response_body_mimes: Vec<String>,
    inbound_only: bool,
    rules: Vec<MockRule>,
}

#[derive(Default)]
struct MockStoreInner {
    by_sha: HashMap<[u8; 32], Arc<CompiledMockProfile>>,
    by_id: HashMap<WafProfileId, [u8; 32]>,
}

/// Content-addressed mock [`WafProfileStore`] used in open-source tests.
pub struct MockWafStore {
    epoch: AtomicU64,
    inner: Mutex<MockStoreInner>,
    snapshot: ArcSwap<HashMap<WafProfileId, Arc<CompiledMockProfile>>>,
    builtin: Arc<CompiledMockProfile>,
}

impl std::fmt::Debug for MockWafStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let inner = self.inner.lock();
        f.debug_struct("MockWafStore")
            .field("unique_compiled_profiles", &inner.by_sha.len())
            .field("registered_profile_ids", &inner.by_id.len())
            .finish_non_exhaustive()
    }
}

impl Default for MockWafStore {
    fn default() -> Self {
        Self::new()
    }
}

impl MockWafStore {
    /// Creates an empty [`MockWafStore`].
    #[must_use]
    pub fn new() -> Self {
        let builtin_bundle = vec![(
            "/preset.conf".to_owned(),
            PRESET_FAST_SEMANTIC_CONF.as_bytes().to_vec(),
        )];
        let builtin = compile_mock_bundle("builtin:mock-fast-semantic", &builtin_bundle)
            .unwrap_or_else(|_| CompiledMockProfile {
                engine_mode: MockEngineMode::On,
                request_body_access: true,
                request_body_limit: DEFAULT_REQUEST_BODY_LIMIT,
                reject_on_limit: true,
                response_body_access: false,
                response_body_limit: DEFAULT_RESPONSE_BODY_LIMIT,
                response_body_mimes: default_response_mimes(),
                inbound_only: true,
                rules: Vec::new(),
            });
        Self {
            epoch: AtomicU64::new(0),
            inner: Mutex::new(MockStoreInner::default()),
            snapshot: ArcSwap::from_pointee(HashMap::new()),
            builtin: Arc::new(builtin),
        }
    }

    fn lookup(&self, id: &WafProfileId) -> Option<Arc<CompiledMockProfile>> {
        if let Some(p) = self.snapshot.load().get(id) {
            return Some(Arc::clone(p));
        }
        is_mock_preset(id.as_str()).then(|| Arc::clone(&self.builtin))
    }
}

struct MockStagedStore {
    by_sha: HashMap<[u8; 32], Arc<CompiledMockProfile>>,
    by_id: HashMap<WafProfileId, [u8; 32]>,
    snapshot: HashMap<WafProfileId, Arc<CompiledMockProfile>>,
}

impl MockStagedStore {
    fn upsert_sync(&mut self, profile: &WafProfileConfig) -> Result<(), WafError> {
        let sha = if profile.content_sha256 == [0u8; 32] {
            compute_bundle_sha256(&profile.directives_bundle)
        } else {
            profile.content_sha256
        };
        let compiled = if let Some(existing) = self.by_sha.get(&sha) {
            Arc::clone(existing)
        } else {
            let built = Arc::new(compile_mock_bundle(
                profile.id.as_str(),
                &profile.directives_bundle,
            )?);
            self.by_sha.insert(sha, Arc::clone(&built));
            built
        };
        self.by_id.insert(profile.id.clone(), sha);
        self.snapshot.insert(profile.id.clone(), compiled);
        Ok(())
    }

    fn gc_unused(&mut self) {
        self.by_sha
            .retain(|sha, _| self.by_id.values().any(|active| active == sha));
    }
}

impl StagedWafStore for MockStagedStore {
    fn reload_profiles(
        &mut self,
        profiles: Vec<WafProfileConfig>,
    ) -> BoxFuture<'_, Result<(), WafError>> {
        Box::pin(async move { self.reload_profiles_sync(&profiles) })
    }

    fn reload_profiles_sync(&mut self, profiles: &[WafProfileConfig]) -> Result<(), WafError> {
        let mut next_by_id = HashMap::with_capacity(profiles.len());
        let mut next_snapshot = HashMap::with_capacity(profiles.len());
        let mut next_by_sha = HashMap::with_capacity(profiles.len());
        for profile in profiles {
            let sha = if profile.content_sha256 == [0u8; 32] {
                compute_bundle_sha256(&profile.directives_bundle)
            } else {
                profile.content_sha256
            };
            let compiled =
                if let Some(existing) = next_by_sha.get(&sha).or_else(|| self.by_sha.get(&sha)) {
                    Arc::clone(existing)
                } else {
                    Arc::new(compile_mock_bundle(
                        profile.id.as_str(),
                        &profile.directives_bundle,
                    )?)
                };
            next_by_sha.insert(sha, Arc::clone(&compiled));
            next_by_id.insert(profile.id.clone(), sha);
            next_snapshot.insert(profile.id.clone(), compiled);
        }
        self.by_sha = next_by_sha;
        self.by_id = next_by_id;
        self.snapshot = next_snapshot;
        Ok(())
    }

    fn upsert_profile(&mut self, profile: WafProfileConfig) -> BoxFuture<'_, Result<(), WafError>> {
        Box::pin(async move { self.upsert_sync(&profile) })
    }

    fn remove_profile(&mut self, id: &WafProfileId) -> bool {
        let removed = self.by_id.remove(id).is_some();
        self.snapshot.remove(id);
        if removed {
            self.gc_unused();
        }
        removed
    }

    fn into_any(self: Box<Self>) -> Box<dyn Any + Send + Sync> {
        self
    }
}

impl WafProfileStore for MockWafStore {
    fn engine_name(&self) -> &'static str {
        "mock"
    }

    fn epoch(&self) -> u64 {
        self.epoch.load(Ordering::Acquire)
    }

    fn unique_compiled_count(&self) -> usize {
        self.inner.lock().by_sha.len()
    }

    fn has_profile(&self, id: &WafProfileId) -> bool {
        self.snapshot.load().contains_key(id) || is_mock_preset(id.as_str())
    }

    fn shares_compiled_instance(&self, a: &WafProfileId, b: &WafProfileId) -> bool {
        let snap = self.snapshot.load();
        match (snap.get(a), snap.get(b)) {
            (Some(pa), Some(pb)) => Arc::ptr_eq(pa, pb),
            _ => false,
        }
    }

    fn is_inbound_only_profile(&self, id: &WafProfileId) -> bool {
        if let Some(profile) = self.snapshot.load().get(id) {
            return profile.inbound_only;
        }
        is_mock_preset(id.as_str())
    }

    fn stage(&self) -> Box<dyn StagedWafStore> {
        let inner = self.inner.lock();
        let snap = self.snapshot.load_full();
        Box::new(MockStagedStore {
            by_sha: inner.by_sha.clone(),
            by_id: inner.by_id.clone(),
            snapshot: (*snap).clone(),
        })
    }

    fn publish(&self, staged: Box<dyn StagedWafStore>) -> Result<(), WafError> {
        let Ok(next) = staged.into_any().downcast::<MockStagedStore>() else {
            return Err(WafError::Compile {
                profile_id: "<publish>".to_owned(),
                reason: "staged WAF store type mismatch for MockWafStore".to_owned(),
            });
        };
        let mut inner = self.inner.lock();
        inner.by_sha = next.by_sha;
        inner.by_id = next.by_id;
        self.snapshot.store(Arc::new(next.snapshot));
        self.epoch.fetch_add(1, Ordering::Release);
        Ok(())
    }

    fn begin_session(
        &self,
        site_id: &SiteId,
        binding: &SiteWafBinding,
        sink: Arc<dyn WafAuditSink>,
    ) -> Option<Box<dyn WafSession>> {
        if binding.mode == WafMode::Off {
            return None;
        }
        let profile_id = binding.profile_id.as_ref()?;
        let profile = self.lookup(profile_id)?;
        let sink_enabled = sink.is_enabled();
        Some(Box::new(MockWafSession::new(
            sink_enabled.then(|| site_id.clone()),
            profile,
            binding,
            sink_enabled.then_some(sink),
        )))
    }

    fn resolve_inbound_fast_handle(
        &self,
        site_id: &SiteId,
        binding: &SiteWafBinding,
        sink: Arc<dyn WafAuditSink>,
    ) -> Option<Arc<dyn InboundWafFastHandle>> {
        if binding.mode == WafMode::Off {
            return None;
        }
        let profile_id = binding.profile_id.as_ref()?;
        let profile = self.lookup(profile_id)?;
        if !profile.inbound_only {
            return None;
        }
        let sink_enabled = sink.is_enabled();
        Some(Arc::new(MockInboundFastHandle {
            site_id: sink_enabled.then(|| site_id.clone()),
            profile,
            binding: binding.clone(),
            sink: sink_enabled.then_some(sink),
        }))
    }
}

#[derive(Debug)]
struct MockInboundFastHandle {
    site_id: Option<SiteId>,
    profile: Arc<CompiledMockProfile>,
    binding: SiteWafBinding,
    sink: Option<Arc<dyn WafAuditSink>>,
}

impl InboundWafFastHandle for MockInboundFastHandle {
    fn begin_session(&self) -> Box<dyn WafSession> {
        Box::new(MockWafSession::new(
            self.site_id.clone(),
            Arc::clone(&self.profile),
            &self.binding,
            self.sink.clone(),
        ))
    }
}

#[allow(clippy::struct_excessive_bools)]
struct MockWafSession {
    site_id: Option<SiteId>,
    profile: Arc<CompiledMockProfile>,
    mode: MockEngineMode,
    disabled_ids: Vec<u32>,
    disabled_ranges: Vec<(u32, u32)>,
    disabled_tags: Vec<String>,
    sink: Option<Arc<dyn WafAuditSink>>,
    uri_raw: String,
    uri_decoded: String,
    path_decoded: String,
    query_args: Vec<(String, String)>,
    req_headers: Vec<(String, String)>,
    req_body: Vec<u8>,
    req_tail: Vec<u8>,
    resp_status: String,
    resp_headers: Vec<(String, String)>,
    resp_body: Vec<u8>,
    resp_content_type: Option<String>,
    interrupted: bool,
    detection_match: bool,
    logged_rule_ids: Vec<u32>,
    audit_suppressed: bool,
    phase5_done: bool,
}

impl std::fmt::Debug for MockWafSession {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MockWafSession")
            .field("site_id", &self.site_id.as_ref().map(SiteId::as_str))
            .field("mode", &self.mode)
            .field("interrupted", &self.interrupted)
            .field("matched_rules", &self.logged_rule_ids.len())
            .finish_non_exhaustive()
    }
}

impl MockWafSession {
    fn new(
        site_id: Option<SiteId>,
        profile: Arc<CompiledMockProfile>,
        binding: &SiteWafBinding,
        sink: Option<Arc<dyn WafAuditSink>>,
    ) -> Self {
        let mode = match binding.mode {
            WafMode::Off => MockEngineMode::Off,
            WafMode::DetectionOnly => MockEngineMode::DetectionOnly,
            WafMode::On => profile.engine_mode,
        };
        Self {
            site_id,
            profile,
            mode,
            disabled_ids: binding.disabled_rule_ids.clone(),
            disabled_ranges: binding.disabled_rule_ranges.clone(),
            disabled_tags: binding.disabled_tags.clone(),
            sink,
            uri_raw: String::new(),
            uri_decoded: String::new(),
            path_decoded: String::new(),
            query_args: Vec::new(),
            req_headers: Vec::new(),
            req_body: Vec::new(),
            req_tail: Vec::new(),
            resp_status: String::new(),
            resp_headers: Vec::new(),
            resp_body: Vec::new(),
            resp_content_type: None,
            interrupted: false,
            detection_match: false,
            logged_rule_ids: Vec::new(),
            audit_suppressed: false,
            phase5_done: false,
        }
    }

    fn rule_exempt(&self, rule: &MockRule) -> bool {
        if self.disabled_ids.contains(&rule.id) {
            return true;
        }
        if self
            .disabled_ranges
            .iter()
            .any(|&(s, e)| rule.id >= s && rule.id <= e)
        {
            return true;
        }
        rule.tags
            .iter()
            .any(|t| self.disabled_tags.iter().any(|dt| dt == t))
    }

    fn record_uri(&mut self, uri: &[u8]) {
        self.uri_raw = String::from_utf8_lossy(uri).into_owned();
        self.uri_decoded = percent_decode_lossy(&self.uri_raw);
        let (path, query) = self
            .uri_raw
            .split_once('?')
            .map_or((self.uri_raw.as_str(), ""), |(p, q)| (p, q));
        self.path_decoded = percent_decode_lossy(path);
        self.query_args.clear();
        for pair in query.split('&').filter(|p| !p.is_empty()) {
            let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
            self.query_args
                .push((percent_decode_lossy(k), percent_decode_lossy(v)));
        }
    }

    fn evaluate_phase(
        &mut self,
        phase: u8,
        body_override: Option<&str>,
    ) -> Option<WafInterruption> {
        if self.mode == MockEngineMode::Off {
            return None;
        }
        let body_decoded_owned;
        let body_str = if let Some(s) = body_override {
            s
        } else if phase == 2 {
            let is_form = self.req_headers.iter().any(|(k, v)| {
                k == "content-type" && v.to_ascii_lowercase().contains("x-www-form-urlencoded")
            });
            body_decoded_owned =
                percent_decode_bytes(&String::from_utf8_lossy(&self.req_body), is_form);
            body_decoded_owned.as_str()
        } else {
            ""
        };
        let post_args = if phase == 2 && !body_str.is_empty() {
            parse_body_args(body_str)
        } else {
            Vec::new()
        };
        let resp_body_owned = if phase == 4 {
            String::from_utf8_lossy(&self.resp_body).into_owned()
        } else {
            String::new()
        };

        let profile = Arc::clone(&self.profile);
        for rule in &profile.rules {
            if rule.phase != phase || self.rule_exempt(rule) {
                continue;
            }
            if !self.rule_matches(rule, body_str, &post_args, &resp_body_owned) {
                continue;
            }
            if rule.log || rule.audit_log {
                self.detection_match = true;
                self.logged_rule_ids.push(rule.id);
            }
            if rule.no_audit_log {
                self.audit_suppressed = true;
            }
            if let Some(action) = rule.action {
                self.detection_match = true;
                if !self.logged_rule_ids.contains(&rule.id) && (rule.log || !rule.no_audit_log) {
                    self.logged_rule_ids.push(rule.id);
                }
                if self.mode == MockEngineMode::On {
                    self.interrupted = true;
                    return Some(WafInterruption {
                        rule_id: rule.id,
                        action,
                        status: rule.status,
                        data: rule.redirect_url.clone(),
                    });
                }
            }
        }
        None
    }

    fn rule_matches(
        &self,
        rule: &MockRule,
        body_str: &str,
        post_args: &[(String, String)],
        resp_body: &str,
    ) -> bool {
        let check = |raw: &str| {
            if rule.lowercase {
                rule.op.matches(&raw.to_ascii_lowercase())
            } else {
                rule.op.matches(raw)
            }
        };
        for var in &rule.vars {
            let hit = match var {
                MockVar::RequestUri => check(&self.uri_decoded) || check(&self.uri_raw),
                MockVar::RequestUriRaw => check(&self.uri_raw),
                MockVar::RequestFilename => check(&self.path_decoded),
                MockVar::ArgsGet => self.query_args.iter().any(|(_, v)| check(v)),
                MockVar::ArgsPost => post_args.iter().any(|(_, v)| check(v)),
                MockVar::Args => {
                    self.query_args.iter().any(|(_, v)| check(v))
                        || post_args.iter().any(|(_, v)| check(v))
                }
                MockVar::ArgsNamed(name) => self
                    .query_args
                    .iter()
                    .chain(post_args.iter())
                    .any(|(k, v)| k.eq_ignore_ascii_case(name) && check(v)),
                MockVar::RequestHeaders => self.req_headers.iter().any(|(_, v)| check(v)),
                MockVar::RequestHeader(name) => self
                    .req_headers
                    .iter()
                    .any(|(k, v)| k.eq_ignore_ascii_case(name) && check(v)),
                MockVar::RequestBody => !body_str.is_empty() && check(body_str),
                MockVar::ResponseStatus => check(&self.resp_status),
                MockVar::ResponseHeader(name) => self
                    .resp_headers
                    .iter()
                    .any(|(k, v)| k.eq_ignore_ascii_case(name) && check(v)),
                MockVar::ResponseBody => check(resp_body),
            };
            if hit {
                return true;
            }
        }
        false
    }
}

impl WafSession for MockWafSession {
    fn eval_phase1(
        &mut self,
        _conn: WafConnInfo,
        uri: &Uri,
        _method: &Method,
        _version: Version,
        headers: &HeaderMap,
    ) -> Option<WafInterruption> {
        let uri_str = uri
            .path_and_query()
            .map_or("/", http::uri::PathAndQuery::as_str);
        self.record_uri(uri_str.as_bytes());
        self.req_headers.clear();
        for (name, val) in headers {
            self.req_headers.push((
                name.as_str().to_ascii_lowercase(),
                String::from_utf8_lossy(val.as_bytes()).into_owned(),
            ));
        }
        self.evaluate_phase(1, None)
    }

    fn eval_phase1_raw(
        &mut self,
        _client_ip: &str,
        _client_port: u16,
        _server_ip: &str,
        _server_port: u16,
        uri: &[u8],
        _method: &[u8],
        _http_version: &[u8],
        headers: &[(&[u8], &[u8])],
    ) -> Option<WafInterruption> {
        self.record_uri(uri);
        self.req_headers.clear();
        for &(name, val) in headers {
            self.req_headers.push((
                String::from_utf8_lossy(name).to_ascii_lowercase(),
                String::from_utf8_lossy(val).into_owned(),
            ));
        }
        self.evaluate_phase(1, None)
    }

    fn is_request_body_accessible(&self) -> bool {
        self.profile.request_body_access && self.mode != MockEngineMode::Off
    }

    fn request_body_limit(&self) -> usize {
        self.profile.request_body_limit
    }

    fn request_body_reject_on_limit(&self) -> bool {
        self.profile.reject_on_limit && self.mode != MockEngineMode::Off
    }

    fn write_request_body(
        &mut self,
        chunk: &[u8],
    ) -> Result<(Option<WafInterruption>, usize), WafError> {
        let limit = self.profile.request_body_limit;
        let remaining = limit.saturating_sub(self.req_body.len());
        let take = chunk.len().min(remaining);
        if take == 0 {
            return Ok((None, 0));
        }
        let slice = &chunk[..take];
        let mut window = Vec::with_capacity(self.req_tail.len() + slice.len());
        window.extend_from_slice(&self.req_tail);
        window.extend_from_slice(slice);
        let is_form = self.req_headers.iter().any(|(k, v)| {
            k == "content-type" && v.to_ascii_lowercase().contains("x-www-form-urlencoded")
        });
        let raw_window = String::from_utf8_lossy(&window);
        let decoded_window = percent_decode_bytes(&raw_window, is_form);

        if self.req_body.len() < 2 * 1024 * 1024 {
            let cap_keep = (2 * 1024 * 1024 - self.req_body.len()).min(take);
            self.req_body.extend_from_slice(&slice[..cap_keep]);
        }
        let keep_tail = window.len().min(STREAM_WINDOW_OVERLAP);
        self.req_tail.clear();
        self.req_tail
            .extend_from_slice(&window[window.len() - keep_tail..]);

        let intr = self.evaluate_phase(2, Some(&decoded_window));
        Ok((intr, take))
    }

    fn process_request_body(&mut self) -> Result<Option<WafInterruption>, WafError> {
        Ok(self.evaluate_phase(2, None))
    }

    fn process_request_body_chunks(
        &mut self,
        chunks: &[&[u8]],
    ) -> Result<Option<WafInterruption>, WafError> {
        let mut combined = String::new();
        for chunk in chunks {
            combined.push_str(&String::from_utf8_lossy(chunk));
        }
        let is_form = self.req_headers.iter().any(|(k, v)| {
            k == "content-type" && v.to_ascii_lowercase().contains("x-www-form-urlencoded")
        });
        let decoded = percent_decode_bytes(&combined, is_form);
        Ok(self.evaluate_phase(2, Some(&decoded)))
    }

    fn eval_phase3(
        &mut self,
        status: StatusCode,
        _version: Version,
        headers: &HeaderMap,
    ) -> Option<WafInterruption> {
        self.resp_status = status.as_u16().to_string();
        self.resp_headers.clear();
        self.resp_content_type = None;
        for (name, val) in headers {
            let key = name.as_str().to_ascii_lowercase();
            let v_str = String::from_utf8_lossy(val.as_bytes()).into_owned();
            if key == "content-type" {
                let base = v_str
                    .split(';')
                    .next()
                    .unwrap_or("")
                    .trim()
                    .to_ascii_lowercase();
                self.resp_content_type = Some(base);
            }
            self.resp_headers.push((key, v_str));
        }
        self.evaluate_phase(3, None)
    }

    fn is_response_body_processable(&self) -> bool {
        if !self.profile.response_body_access || self.mode == MockEngineMode::Off {
            return false;
        }
        let Some(ref mime) = self.resp_content_type else {
            return false;
        };
        self.profile
            .response_body_mimes
            .iter()
            .any(|allowed| allowed == mime)
    }

    fn response_body_limit(&self) -> usize {
        self.profile.response_body_limit
    }

    fn write_response_body(
        &mut self,
        chunk: &[u8],
    ) -> Result<(Option<WafInterruption>, usize), WafError> {
        let rem = self
            .profile
            .response_body_limit
            .saturating_sub(self.resp_body.len());
        let take = chunk.len().min(rem);
        self.resp_body.extend_from_slice(&chunk[..take]);
        Ok((None, take))
    }

    fn process_response_body(&mut self) -> Result<Option<WafInterruption>, WafError> {
        Ok(self.evaluate_phase(4, None))
    }

    fn is_interrupted(&self) -> bool {
        self.interrupted
    }

    fn has_detection_match(&self) -> bool {
        self.detection_match
    }

    fn finish_logging(&mut self) {
        if self.phase5_done {
            return;
        }
        self.phase5_done = true;
        let Some(sink) = self.sink.as_ref() else {
            return;
        };
        if !self.interrupted && (!self.detection_match || self.audit_suppressed) {
            return;
        }
        let Some(site_id) = self.site_id.as_ref() else {
            return;
        };
        let mut json = String::from("{\"class_uid\":4002,\"category_uid\":4,\"site_id\":\"");
        push_json_escaped(&mut json, site_id.as_str());
        json.push_str("\",\"finding_info\":{\"triggered_rule_ids\":[");
        for (idx, id) in self.logged_rule_ids.iter().enumerate() {
            if idx > 0 {
                json.push(',');
            }
            let _ = write!(json, "{id}");
        }
        json.push_str("]}}");
        sink.push_ocsf(site_id, json.into_bytes());
    }
}

impl Drop for MockWafSession {
    fn drop(&mut self) {
        if !self.phase5_done {
            self.finish_logging();
        }
    }
}

fn is_mock_preset(id: &str) -> bool {
    matches!(
        id,
        MOCK_FAST_SEMANTIC_PROFILE_ID
            | MOCK_FAST_SEMANTIC_ALIAS
            | MOCK_SEMANTIC_PROFILE_ID
            | MOCK_SEMANTIC_ALIAS
            | MOCK_SEMANTIC_V3_PROFILE_ID
    )
}

fn default_response_mimes() -> Vec<String> {
    vec![
        "text/plain".to_owned(),
        "text/html".to_owned(),
        "text/xml".to_owned(),
        "application/json".to_owned(),
    ]
}

fn compile_mock_bundle(
    profile_id: &str,
    bundle: &[(String, Vec<u8>)],
) -> Result<CompiledMockProfile, WafError> {
    let mut engine_mode = MockEngineMode::On;
    let mut request_body_access = false;
    let mut request_body_limit = DEFAULT_REQUEST_BODY_LIMIT;
    let mut reject_on_limit = false;
    let mut response_body_access = false;
    let mut response_body_limit = DEFAULT_RESPONSE_BODY_LIMIT;
    let mut response_body_mimes = default_response_mimes();
    let mut rules = Vec::new();

    for (path, bytes) in bundle {
        let ext = std::path::Path::new(path).extension();
        if ext.is_some_and(|e| {
            e.eq_ignore_ascii_case("data")
                || e.eq_ignore_ascii_case("txt")
                || e.eq_ignore_ascii_case("list")
        }) {
            continue;
        }
        let text = std::str::from_utf8(bytes).map_err(|err| WafError::Compile {
            profile_id: profile_id.to_owned(),
            reason: format!("non-UTF-8 directives in `{path}`: {err}"),
        })?;
        let lines = join_continued_lines(text);
        for raw_line in lines {
            let line = raw_line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            if let Some(rest) = line.strip_prefix("SecRuleEngine ") {
                engine_mode = match rest.trim().to_ascii_lowercase().as_str() {
                    "on" => MockEngineMode::On,
                    "off" => MockEngineMode::Off,
                    "detectiononly" => MockEngineMode::DetectionOnly,
                    other => {
                        return Err(WafError::Compile {
                            profile_id: profile_id.to_owned(),
                            reason: format!("unknown SecRuleEngine mode `{other}`"),
                        });
                    }
                };
            } else if let Some(rest) = line.strip_prefix("SecRequestBodyAccess ") {
                request_body_access = rest.trim().eq_ignore_ascii_case("on");
            } else if let Some(rest) = line.strip_prefix("SecRequestBodyLimit ") {
                request_body_limit =
                    rest.trim()
                        .parse::<usize>()
                        .map_err(|err| WafError::Compile {
                            profile_id: profile_id.to_owned(),
                            reason: format!("invalid SecRequestBodyLimit: {err}"),
                        })?;
            } else if let Some(rest) = line.strip_prefix("SecRequestBodyLimitAction ") {
                reject_on_limit = rest.trim().eq_ignore_ascii_case("reject");
            } else if let Some(rest) = line.strip_prefix("SecResponseBodyAccess ") {
                response_body_access = rest.trim().eq_ignore_ascii_case("on");
            } else if let Some(rest) = line.strip_prefix("SecResponseBodyLimit ") {
                response_body_limit =
                    rest.trim()
                        .parse::<usize>()
                        .map_err(|err| WafError::Compile {
                            profile_id: profile_id.to_owned(),
                            reason: format!("invalid SecResponseBodyLimit: {err}"),
                        })?;
            } else if let Some(rest) = line.strip_prefix("SecResponseBodyMimeType ") {
                let mimes: Vec<String> = rest
                    .split_whitespace()
                    .map(str::to_ascii_lowercase)
                    .collect();
                if !mimes.is_empty() {
                    response_body_mimes = mimes;
                }
            } else if line.starts_with("SecRequestBodyInMemoryLimit ")
                || line.starts_with("SecAuditEngine ")
                || line.starts_with("SecStreamInspect ")
                || line.starts_with("SecStreamWindowSize ")
            {
                // Accepted as benign metadata in the mock engine.
            } else if let Some(rest) = line.strip_prefix("SecRule ") {
                rules.push(parse_mock_rule(profile_id, rest)?);
            } else {
                return Err(WafError::Compile {
                    profile_id: profile_id.to_owned(),
                    reason: format!("unsupported directive in mock engine: `{line}`"),
                });
            }
        }
    }

    let inbound_only = !response_body_access && !rules.iter().any(|r| r.phase >= 3);
    Ok(CompiledMockProfile {
        engine_mode,
        request_body_access,
        request_body_limit,
        reject_on_limit,
        response_body_access,
        response_body_limit,
        response_body_mimes,
        inbound_only,
        rules,
    })
}

fn join_continued_lines(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut buf = String::new();
    for line in text.lines() {
        let trimmed_end = line.trim_end();
        if let Some(prefix) = trimmed_end.strip_suffix('\\') {
            buf.push_str(prefix);
            buf.push(' ');
        } else {
            buf.push_str(line);
            out.push(std::mem::take(&mut buf));
        }
    }
    if !buf.is_empty() {
        out.push(buf);
    }
    out
}

fn parse_mock_rule(profile_id: &str, rest: &str) -> Result<MockRule, WafError> {
    let tokens = tokenize_rule(rest).map_err(|reason| WafError::Compile {
        profile_id: profile_id.to_owned(),
        reason,
    })?;
    if tokens.len() < 3 {
        return Err(WafError::Compile {
            profile_id: profile_id.to_owned(),
            reason: format!("SecRule requires 3 arguments, got {}", tokens.len()),
        });
    }
    let vars = parse_mock_vars(&tokens[0]);
    let op = parse_mock_op(profile_id, &tokens[1])?;

    let mut id = 0u32;
    let mut phase = 2u8;
    let mut action = None;
    let mut status = 403u16;
    let mut redirect_url = String::new();
    let mut log = false;
    let mut audit_log = false;
    let mut no_audit_log = false;
    let mut lowercase = false;
    let mut tags = Vec::new();

    for raw in split_actions(&tokens[2]) {
        let item = raw.trim();
        if item.is_empty() {
            continue;
        }
        let lower = item.to_ascii_lowercase();
        if let Some(v) = item.strip_prefix("id:") {
            id = v.trim().parse::<u32>().unwrap_or(0);
        } else if let Some(v) = item.strip_prefix("phase:") {
            phase = v.trim().parse::<u8>().unwrap_or(2);
        } else if let Some(v) = item.strip_prefix("status:") {
            status = v.trim().parse::<u16>().unwrap_or(403);
        } else if let Some(v) = item.strip_prefix("redirect:") {
            action = Some(WafInterruptionAction::Redirect);
            unquote(v.trim()).clone_into(&mut redirect_url);
        } else if let Some(v) = item.strip_prefix("tag:") {
            tags.push(unquote(v.trim()).to_owned());
        } else if lower == "deny" || lower == "block" {
            action = Some(WafInterruptionAction::Deny);
        } else if lower == "drop" {
            action = Some(WafInterruptionAction::Drop);
        } else if lower == "pass" {
            action = None;
        } else if lower == "log" {
            log = true;
        } else if lower == "auditlog" {
            audit_log = true;
        } else if lower == "noauditlog" || lower == "nolog" {
            no_audit_log = true;
        } else if lower == "t:lowercase" {
            lowercase = true;
        }
    }

    Ok(MockRule {
        id,
        phase,
        vars,
        op,
        lowercase,
        action,
        status,
        redirect_url,
        log,
        audit_log,
        no_audit_log,
        tags,
    })
}

fn parse_mock_vars(spec: &str) -> Vec<MockVar> {
    let mut vars = Vec::new();
    for raw in spec.split('|') {
        let v = raw.trim();
        if v.starts_with('!') || v.is_empty() {
            continue;
        }
        let var = if v.eq_ignore_ascii_case("REQUEST_URI") {
            MockVar::RequestUri
        } else if v.eq_ignore_ascii_case("REQUEST_URI_RAW") {
            MockVar::RequestUriRaw
        } else if v.eq_ignore_ascii_case("REQUEST_FILENAME") {
            MockVar::RequestFilename
        } else if v.eq_ignore_ascii_case("ARGS") {
            MockVar::Args
        } else if v.eq_ignore_ascii_case("ARGS_GET") {
            MockVar::ArgsGet
        } else if v.eq_ignore_ascii_case("ARGS_POST") {
            MockVar::ArgsPost
        } else if let Some(name) = v
            .strip_prefix("ARGS:")
            .or_else(|| v.strip_prefix("ARGS_GET:"))
            .or_else(|| v.strip_prefix("ARGS_POST:"))
        {
            MockVar::ArgsNamed(name.to_owned())
        } else if v.eq_ignore_ascii_case("REQUEST_HEADERS") {
            MockVar::RequestHeaders
        } else if let Some(name) = v.strip_prefix("REQUEST_HEADERS:") {
            MockVar::RequestHeader(name.to_ascii_lowercase())
        } else if v.eq_ignore_ascii_case("REQUEST_BODY") {
            MockVar::RequestBody
        } else if v.eq_ignore_ascii_case("RESPONSE_STATUS") {
            MockVar::ResponseStatus
        } else if let Some(name) = v.strip_prefix("RESPONSE_HEADERS:") {
            MockVar::ResponseHeader(name.to_ascii_lowercase())
        } else if v.eq_ignore_ascii_case("RESPONSE_BODY") {
            MockVar::ResponseBody
        } else {
            continue;
        };
        vars.push(var);
    }
    vars
}

fn parse_mock_op(profile_id: &str, raw: &str) -> Result<MockOp, WafError> {
    if let Some(arg) = raw.strip_prefix("@contains ") {
        Ok(MockOp::Contains(arg.to_owned()))
    } else if let Some(arg) = raw.strip_prefix("@streq ") {
        Ok(MockOp::StrEq(arg.to_owned()))
    } else if let Some(arg) = raw.strip_prefix("@pm ") {
        Ok(MockOp::Pm(
            arg.split_whitespace().map(str::to_owned).collect(),
        ))
    } else if let Some(pattern) = raw.strip_prefix("@rx ") {
        compile_regex_op(profile_id, pattern)
    } else {
        compile_regex_op(profile_id, raw)
    }
}

fn compile_regex_op(profile_id: &str, pattern: &str) -> Result<MockOp, WafError> {
    let db = Compiler::new()
        .compile_block(&[Pattern::regex(0, pattern, PatternFlags::SINGLEMATCH)])
        .map_err(|err| WafError::Compile {
            profile_id: profile_id.to_owned(),
            reason: format!("invalid regex `{pattern}`: {err}"),
        })?;
    Ok(MockOp::Regex(db))
}

fn tokenize_rule(input: &str) -> Result<Vec<String>, String> {
    let mut out = Vec::new();
    let mut chars = input.chars().peekable();
    while let Some(&ch) = chars.peek() {
        if ch.is_whitespace() {
            let _ = chars.next();
            continue;
        }
        if ch == '"' {
            let _ = chars.next();
            let mut s = String::new();
            let mut closed = false;
            while let Some(c) = chars.next() {
                if c == '\\' {
                    if let Some(next) = chars.next() {
                        if next != '"' && next != '\\' {
                            s.push('\\');
                        }
                        s.push(next);
                    }
                } else if c == '"' {
                    closed = true;
                    break;
                } else {
                    s.push(c);
                }
            }
            if !closed {
                return Err("unterminated quoted string in SecRule".to_owned());
            }
            out.push(s);
        } else {
            let mut s = String::new();
            while let Some(&c) = chars.peek() {
                if c.is_whitespace() {
                    break;
                }
                s.push(c);
                let _ = chars.next();
            }
            out.push(s);
        }
    }
    Ok(out)
}

fn split_actions(actions: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let mut start = 0usize;
    let mut in_single = false;
    for (idx, ch) in actions.char_indices() {
        if ch == '\'' {
            in_single = !in_single;
        } else if ch == ',' && !in_single {
            out.push(&actions[start..idx]);
            start = idx + 1;
        }
    }
    out.push(&actions[start..]);
    out
}

fn unquote(s: &str) -> &str {
    s.strip_prefix('\'')
        .and_then(|r| r.strip_suffix('\''))
        .unwrap_or(s)
}

fn parse_body_args(body: &str) -> Vec<(String, String)> {
    let trimmed = body.trim();
    if trimmed.starts_with('{') {
        // Lightweight JSON string/field extraction for test payloads.
        let out = vec![("_json".to_owned(), trimmed.to_owned())];
        return out;
    }
    let mut out = Vec::new();
    for pair in trimmed.split('&').filter(|p| !p.is_empty()) {
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        out.push((percent_decode_lossy(k), percent_decode_lossy(v)));
    }
    out
}

fn percent_decode_lossy(input: &str) -> String {
    percent_decode_bytes(input, true)
}

fn percent_decode_bytes(input: &str, plus_as_space: bool) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let (Some(h), Some(l)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2]))
        {
            out.push((h << 4) | l);
            i += 3;
            continue;
        }
        if plus_as_space && bytes[i] == b'+' {
            out.push(b' ');
        } else {
            out.push(bytes[i]);
        }
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

const fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn push_json_escaped(out: &mut String, s: &str) {
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::waf::audit::{MemoryWafAuditSink, noop_audit_sink};

    #[tokio::test]
    async fn mock_store_deduplicates_and_classifies_inbound_only() {
        let store = MockWafEngine
            .create_store()
            .unwrap_or_else(|_| unreachable!());
        let bundle = vec![(
            "/rules.conf".to_owned(),
            b"SecRuleEngine On\nSecResponseBodyAccess Off\nSecRule ARGS:q \"@streq bad\" \"id:101,phase:2,deny,status:403\"".to_vec(),
        )];
        let sha = compute_bundle_sha256(&bundle);
        let p1 = WafProfileConfig {
            id: WafProfileId::new("a"),
            tenant_id: None,
            content_sha256: sha,
            directives_bundle: bundle.clone(),
        };
        let p2 = WafProfileConfig {
            id: WafProfileId::new("b"),
            tenant_id: None,
            content_sha256: sha,
            directives_bundle: bundle,
        };
        store
            .reload_profiles(vec![p1, p2])
            .await
            .unwrap_or_else(|_| unreachable!());
        assert_eq!(store.unique_compiled_count(), 1);
        assert!(store.shares_compiled_instance(&WafProfileId::new("a"), &WafProfileId::new("b")));
        assert!(store.is_inbound_only_profile(&WafProfileId::new("a")));

        let sink = Arc::new(MemoryWafAuditSink::new(16));
        let binding = SiteWafBinding {
            profile_id: Some(WafProfileId::new("a")),
            mode: WafMode::On,
            ..Default::default()
        };
        let mut session = store
            .begin_session(&SiteId::new("s1"), &binding, sink.clone())
            .unwrap_or_else(|| unreachable!());
        assert!(
            session
                .eval_phase1_raw(
                    "127.0.0.1",
                    1,
                    "127.0.0.1",
                    80,
                    b"/?q=bad",
                    b"GET",
                    b"HTTP/1.1",
                    &[]
                )
                .is_none()
        );
        let intr = session
            .process_request_body()
            .unwrap_or_else(|_| unreachable!());
        assert_eq!(intr.map(|i| i.status), Some(403));
        session.finish_logging();
        assert_eq!(sink.len(), 1);

        let exempt_binding = SiteWafBinding {
            disabled_rule_ids: vec![101],
            ..binding
        };
        let mut exempt_session = store
            .begin_session(&SiteId::new("s1"), &exempt_binding, noop_audit_sink())
            .unwrap_or_else(|| unreachable!());
        let _ = exempt_session.eval_phase1_raw(
            "127.0.0.1",
            1,
            "127.0.0.1",
            80,
            b"/?q=bad",
            b"GET",
            b"HTTP/1.1",
            &[],
        );
        assert!(
            exempt_session
                .process_request_body()
                .unwrap_or_else(|_| unreachable!())
                .is_none()
        );
    }
}
