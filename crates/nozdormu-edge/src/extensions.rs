//! Compile-time extension bundle injected by `nozdormu-edge` embedders and downstream
//! distributions such as `nozdormu-pro`.

use std::sync::Arc;

use nozdormu_edge_proxy::{ModuleRegistry, UnsupportedWafEngine, WafAuditSink, WafEngine};

/// Optional in-process extensions wired into every [`EdgeRuntime`](crate::EdgeRuntime) mode
/// (`standalone`, `file-watch`, `kubernetes`, `cluster`, and `--role worker`).
#[derive(Clone)]
pub struct EdgeExtensions {
    modules: Arc<ModuleRegistry>,
    waf_engine: Arc<dyn WafEngine>,
    waf_audit_sink: Option<Arc<dyn WafAuditSink>>,
}

impl std::fmt::Debug for EdgeExtensions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EdgeExtensions")
            .field("waf_engine", &self.waf_engine.name())
            .field("has_waf_audit_sink", &self.waf_audit_sink.is_some())
            .finish_non_exhaustive()
    }
}

impl Default for EdgeExtensions {
    fn default() -> Self {
        Self::new()
    }
}

impl EdgeExtensions {
    /// Creates a default open-source extension bundle with an empty [`ModuleRegistry`] and
    /// [`UnsupportedWafEngine`] (fail-closed if WAF is activated).
    #[must_use]
    pub fn new() -> Self {
        Self {
            modules: Arc::new(ModuleRegistry::new()),
            waf_engine: Arc::new(UnsupportedWafEngine),
            waf_audit_sink: None,
        }
    }

    /// Sets the in-process HTTP [`ModuleRegistry`].
    #[must_use]
    pub fn with_modules(mut self, modules: Arc<ModuleRegistry>) -> Self {
        self.modules = modules;
        self
    }

    /// Sets the pluggable [`WafEngine`] (e.g. `zephrys` adapter in `nozdormu-pro`).
    #[must_use]
    pub fn with_waf_engine(mut self, waf_engine: Arc<dyn WafEngine>) -> Self {
        self.waf_engine = waf_engine;
        self
    }

    /// Sets an explicit default [`WafAuditSink`] for `standalone` / `file-watch` / `kubernetes`
    /// modes.
    #[must_use]
    pub fn with_waf_audit_sink(mut self, sink: Arc<dyn WafAuditSink>) -> Self {
        self.waf_audit_sink = Some(sink);
        self
    }

    /// Returns the registered [`ModuleRegistry`].
    #[must_use]
    pub fn modules(&self) -> &Arc<ModuleRegistry> {
        &self.modules
    }

    /// Returns the registered [`WafEngine`].
    #[must_use]
    pub fn waf_engine(&self) -> &Arc<dyn WafEngine> {
        &self.waf_engine
    }

    /// Returns the optional explicit [`WafAuditSink`].
    #[must_use]
    pub fn waf_audit_sink(&self) -> Option<&Arc<dyn WafAuditSink>> {
        self.waf_audit_sink.as_ref()
    }
}
