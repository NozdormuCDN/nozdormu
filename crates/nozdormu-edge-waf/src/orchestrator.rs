//! 5-phase zero-copy streaming WAF transaction orchestration with per-site runtime exemption
//! overlays and OCSF (`class_uid: 4002`) Phase 5 emission.

use std::net::SocketAddr;
use std::sync::Arc;

use http::{HeaderMap, Method, StatusCode, Uri, Version};
use nozdormu_proto::{SiteId, SiteWafBinding, WafMode};
use zephrys::{
    AuditFormatter, AuditLogParts, Interruption, InterruptionAction, OcsfAuditFormatter,
    RuleEngineMode, Transaction,
};

use crate::audit::WafAuditSink;
use crate::error::WafError;
use crate::pool::WafProfilePool;

/// Re-exported WAF interruption action (`Deny`, `Drop`, `Redirect`).
pub type WafInterruptionAction = InterruptionAction;

/// Re-exported WAF interruption metadata (`rule_id`, `action`, `status`, `data`).
pub type WafInterruption = Interruption;

/// Connection endpoint metadata supplied to WAF Phase 1 (`process_connection`).
#[derive(Debug, Clone, Copy)]
pub struct WafConnInfo {
    /// Downstream client socket address.
    pub client_addr: SocketAddr,
    /// Edge listener local socket address.
    pub local_addr: SocketAddr,
}

/// Active per-request `zephrys::Transaction` bound to a site's exemption overlay and OCSF sink.
pub struct WafTransaction {
    site_id: Option<SiteId>,
    tx: Transaction,
    sink: Option<Arc<dyn WafAuditSink>>,
    phase5_done: bool,
}

impl std::fmt::Debug for WafTransaction {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WafTransaction")
            .field("site_id", &self.site_id.as_ref().map(SiteId::as_str))
            .field("tx_id", &self.tx.id())
            .field("interrupted", &self.tx.is_interrupted())
            .field("matched_rules", &self.tx.matched_rules().len())
            .finish_non_exhaustive()
    }
}

impl WafProfilePool {
    /// Creates a [`WafTransaction`] for `site_id` using `binding` if WAF inspection is active.
    ///
    /// Applies per-site runtime mode (`Off` / `DetectionOnly` / `On`), `disabled_rule_ids`,
    /// `disabled_rule_ranges`, and `disabled_tags` onto the transaction with zero rule
    /// recompilation. Returns `None` when `binding.mode == WafMode::Off` or the profile is absent.
    #[must_use]
    pub fn begin_transaction(
        &self,
        site_id: &SiteId,
        binding: &SiteWafBinding,
        sink: Arc<dyn WafAuditSink>,
    ) -> Option<WafTransaction> {
        if binding.mode == WafMode::Off {
            return None;
        }
        let profile_id = binding.profile_id.as_ref()?;
        let has_exemptions = !binding.disabled_rule_ids.is_empty()
            || !binding.disabled_rule_ranges.is_empty()
            || !binding.disabled_tags.is_empty();
        let tx = self.with_profile(profile_id, |waf| {
            let mut tx = waf.new_transaction();
            tx.set_rule_engine(map_waf_mode(binding.mode));
            if has_exemptions {
                let overlay = self.get_or_compile_overlay(
                    profile_id,
                    waf,
                    &binding.disabled_rule_ids,
                    &binding.disabled_rule_ranges,
                    &binding.disabled_tags,
                );
                tx.set_exemption_overlay(overlay);
            }
            tx
        })?;
        let sink_enabled = sink.is_enabled();
        Some(WafTransaction {
            site_id: sink_enabled.then(|| site_id.clone()),
            tx,
            sink: sink_enabled.then_some(sink),
            phase5_done: false,
        })
    }
}

/// Applies per-site runtime exemptions onto a [`zephrys::Transaction`] without recompiling rules.
pub fn apply_site_overlay(tx: &mut Transaction, binding: &SiteWafBinding) {
    tx.set_rule_engine(map_waf_mode(binding.mode));
    if !binding.disabled_rule_ids.is_empty() {
        tx.disable_rule_ids(binding.disabled_rule_ids.iter().copied());
    }
    for &(start, end) in &binding.disabled_rule_ranges {
        tx.disable_rule_range(start, end);
    }
    if !binding.disabled_tags.is_empty() {
        tx.disable_rule_tags(&binding.disabled_tags);
    }
}

const fn map_waf_mode(mode: WafMode) -> RuleEngineMode {
    match mode {
        WafMode::Off => RuleEngineMode::Off,
        WafMode::DetectionOnly => RuleEngineMode::DetectionOnly,
        WafMode::On => RuleEngineMode::On,
    }
}

impl WafTransaction {
    /// Phase 1: feeds connection metadata, request URI/method/protocol, and raw request header
    /// bytes, then evaluates Phase 1 rules.
    pub fn eval_phase1(
        &mut self,
        conn: WafConnInfo,
        uri: &Uri,
        method: &Method,
        version: Version,
        headers: &HeaderMap,
    ) -> Option<WafInterruption> {
        let mut client_buf = [0u8; 48];
        let mut server_buf = [0u8; 48];
        let client_ip = format_ip_stack(conn.client_addr.ip(), &mut client_buf);
        let server_ip = format_ip_stack(conn.local_addr.ip(), &mut server_buf);
        self.tx.process_connection(
            client_ip,
            conn.client_addr.port(),
            server_ip,
            conn.local_addr.port(),
        );

        let uri_str = uri
            .path_and_query()
            .map_or("/", http::uri::PathAndQuery::as_str);
        self.tx.process_uri_bytes(
            uri_str.as_bytes(),
            method.as_str().as_bytes(),
            http_version_str(version).as_bytes(),
        );

        for (name, val) in headers {
            self.tx
                .add_request_header_bytes(name.as_str().as_bytes(), val.as_bytes());
        }

        self.tx.process_request_headers()
    }

    /// Pre-reserves request body buffer capacity (capped by `SecRequestBodyLimit`).
    pub fn reserve_request_body(&mut self, hint: usize) {
        self.tx.reserve_request_body(hint);
    }

    /// Returns `true` when `SecRequestBodyAccess On` is active for this WAF profile.
    #[must_use]
    pub fn is_request_body_accessible(&self) -> bool {
        self.tx.is_request_body_accessible()
    }

    /// Returns the configured `SecRequestBodyLimit` in bytes.
    #[must_use]
    pub fn request_body_limit(&self) -> usize {
        self.tx.settings().request_body_limit
    }

    /// Phase 2 (streaming chunk): feeds a request body chunk into `zephrys`.
    ///
    /// # Errors
    ///
    /// Returns [`WafError::Body`] if `zephrys` rejects or fails body processing.
    pub fn write_request_body(
        &mut self,
        chunk: &[u8],
    ) -> Result<(Option<WafInterruption>, usize), WafError> {
        Ok(self.tx.write_request_body(chunk)?)
    }

    /// Phase 2 (finalize): evaluates Phase 2 rules against request URI args & accumulated body.
    ///
    /// # Errors
    ///
    /// Returns [`WafError::Body`] if body processing fails.
    pub fn process_request_body(&mut self) -> Result<Option<WafInterruption>, WafError> {
        Ok(self.tx.process_request_body()?)
    }

    /// Phase 2 (single-copy chunks): evaluates Phase 2 rules directly against buffered request
    /// body chunks (`Bytes`, `&[u8]`, etc.), avoiding the extra `req_body_buf` copy.
    ///
    /// # Errors
    ///
    /// Returns [`WafError::Body`] if body processing fails.
    pub fn process_request_body_chunks<B: AsRef<[u8]>>(
        &mut self,
        chunks: &[B],
    ) -> Result<Option<WafInterruption>, WafError> {
        Ok(self.tx.process_request_body_chunks(chunks)?)
    }

    /// Returns `true` when `SecRequestBodyLimitAction Reject` is active and rule engine is on.
    #[must_use]
    pub fn request_body_reject_on_limit(&self) -> bool {
        self.tx.settings().request_body_limit_action == zephrys::BodyLimitAction::Reject
            && !self.tx.is_rule_engine_off()
    }

    /// Phase 3: feeds upstream response headers and status, then evaluates Phase 3 rules.
    ///
    /// Callers MUST skip Phase 3/4 on edge cache hits.
    pub fn eval_phase3(
        &mut self,
        status: StatusCode,
        version: Version,
        headers: &HeaderMap,
    ) -> Option<WafInterruption> {
        for (name, val) in headers {
            self.tx
                .add_response_header_bytes(name.as_str().as_bytes(), val.as_bytes());
        }
        self.tx
            .process_response_headers(status.as_u16(), http_version_str(version))
    }

    /// Returns `true` only when `SecResponseBodyAccess On` is active AND the response MIME type
    /// matches `SecResponseBodyMimeType`.
    ///
    /// When `false`, callers MUST stream the response body directly with zero WAF buffering.
    #[must_use]
    pub fn is_response_body_processable(&self) -> bool {
        self.tx.is_response_body_processable()
    }

    /// Returns the configured `SecResponseBodyLimit` in bytes.
    #[must_use]
    pub fn response_body_limit(&self) -> usize {
        self.tx.settings().response_body_limit
    }

    /// Phase 4 (streaming chunk): feeds a response body chunk when
    /// [`is_response_body_processable`](Self::is_response_body_processable) is `true`.
    ///
    /// # Errors
    ///
    /// Returns [`WafError::Body`] if response body processing fails.
    pub fn write_response_body(
        &mut self,
        chunk: &[u8],
    ) -> Result<(Option<WafInterruption>, usize), WafError> {
        Ok(self.tx.write_response_body(chunk)?)
    }

    /// Phase 4 (finalize): evaluates Phase 4 rules against response metadata/body.
    ///
    /// # Errors
    ///
    /// Returns [`WafError::Body`] if response body processing fails.
    pub fn process_response_body(&mut self) -> Result<Option<WafInterruption>, WafError> {
        Ok(self.tx.process_response_body()?)
    }

    /// Returns `true` if any Phase 1..4 rule interrupted the transaction.
    #[must_use]
    pub fn is_interrupted(&self) -> bool {
        self.tx.is_interrupted()
    }

    /// Returns `true` if a rule matched in `DetectionOnly` mode.
    #[must_use]
    pub fn has_detection_match(&self) -> bool {
        self.tx.detection_only_interruption().is_some()
            || self.tx.has_logged_or_disruptive_match()
    }

    /// Phase 5: runs `process_logging()` and, whenever rules matched or the transaction was
    /// interrupted, formats OCSF (`class_uid: 4002`) JSON bytes via
    /// [`zephrys::OcsfAuditFormatter`] and pushes into the [`WafAuditSink`].
    ///
    /// Idempotent: calling more than once is a no-op.
    pub fn finish_logging(&mut self) {
        if self.phase5_done {
            return;
        }
        self.phase5_done = true;
        self.tx.process_logging();

        let Some(sink) = self.sink.as_ref() else {
            return;
        };

        let has_reportable_match = self.tx.has_logged_or_disruptive_match();

        if self.tx.is_interrupted()
            || self.tx.detection_only_interruption().is_some()
            || (!self.tx.is_audit_suppressed_explicitly() && has_reportable_match)
        {
            let log = self.tx.audit_log();
            let site_id = self.site_id.as_ref();
            match OcsfAuditFormatter.format(&log, AuditLogParts::default()) {
                Ok(ocsf_bytes) => {
                    if let Some(sid) = site_id {
                        sink.push_ocsf(sid, ocsf_bytes);
                    }
                }
                Err(err) => {
                    let site_name = site_id.map_or("", SiteId::as_str);
                    tracing::warn!(site = %site_name, error = %err, "failed to format OCSF WAF audit log");
                }
            }
        }
    }
}

fn format_ip_stack(ip: std::net::IpAddr, buf: &mut [u8; 48]) -> &str {
    use std::io::Write as _;
    let mut cursor = std::io::Cursor::new(&mut buf[..]);
    let _ = write!(cursor, "{ip}");
    let len = usize::try_from(cursor.position()).unwrap_or(0);
    std::str::from_utf8(&buf[..len]).unwrap_or("")
}

impl Drop for WafTransaction {
    fn drop(&mut self) {
        if !self.phase5_done {
            self.finish_logging();
        }
    }
}

const fn http_version_str(version: Version) -> &'static str {
    match version {
        Version::HTTP_09 => "HTTP/0.9",
        Version::HTTP_10 => "HTTP/1.0",
        Version::HTTP_2 => "HTTP/2.0",
        Version::HTTP_3 => "HTTP/3.0",
        _ => "HTTP/1.1",
    }
}

#[cfg(test)]
mod tests {
    use nozdormu_proto::{WafProfileConfig, WafProfileId};

    use super::*;
    use crate::audit::MemoryWafAuditSink;
    use crate::pool::compute_bundle_sha256;

    #[tokio::test]
    async fn shared_profile_applies_per_site_exemptions_and_emits_ocsf() {
        let pool = WafProfilePool::new();
        let bundle = vec![(
            "/waf.conf".to_owned(),
            br#"
SecRuleEngine On
SecRequestBodyAccess On
SecResponseBodyAccess On
SecResponseBodyMimeType text/plain text/html
SecRule ARGS:q "@rx attack" "id:9001,phase:2,deny,status:403,tag:'sqli',msg:'SQLi detected'"
"#
            .to_vec(),
        )];
        let sha = compute_bundle_sha256(&bundle);
        pool.upsert_profile(WafProfileConfig {
            id: WafProfileId::new("shared-crs"),
            tenant_id: None,
            content_sha256: sha,
            directives_bundle: bundle,
        })
        .await
        .unwrap();

        let sink = Arc::new(MemoryWafAuditSink::new(64));
        let conn = WafConnInfo {
            client_addr: "192.0.2.5:12345".parse().unwrap(),
            local_addr: "127.0.0.1:8080".parse().unwrap(),
        };

        // Site A: enforces rule 9001 and emits OCSF JSON
        let binding_a = SiteWafBinding {
            profile_id: Some(WafProfileId::new("shared-crs")),
            mode: WafMode::On,
            ..Default::default()
        };
        let mut tx_a = pool
            .begin_transaction(
                &SiteId::new("site-a"),
                &binding_a,
                Arc::clone(&sink) as Arc<dyn WafAuditSink>,
            )
            .unwrap();
        let uri: Uri = "/search?q=attack".parse().unwrap();
        assert!(
            tx_a.eval_phase1(
                conn,
                &uri,
                &Method::GET,
                Version::HTTP_11,
                &HeaderMap::new()
            )
            .is_none()
        );
        let intr_a = tx_a.process_request_body().unwrap();
        assert_eq!(intr_a.as_ref().map(|i| i.status), Some(403));
        tx_a.finish_logging();

        // Site B: exempts by tag `'sqli'` without recompilation!
        let binding_b = SiteWafBinding {
            profile_id: Some(WafProfileId::new("shared-crs")),
            mode: WafMode::On,
            disabled_tags: vec!["sqli".to_owned()],
            ..Default::default()
        };
        let mut tx_b = pool
            .begin_transaction(
                &SiteId::new("site-b"),
                &binding_b,
                Arc::clone(&sink) as Arc<dyn WafAuditSink>,
            )
            .unwrap();
        assert!(
            tx_b.eval_phase1(
                conn,
                &uri,
                &Method::GET,
                Version::HTTP_11,
                &HeaderMap::new()
            )
            .is_none()
        );
        assert!(tx_b.process_request_body().unwrap().is_none());

        // Non-inspected MIME type (image/png) reports `is_response_body_processable() == false`
        let mut resp_hdrs = HeaderMap::new();
        resp_hdrs.insert(
            http::header::CONTENT_TYPE,
            http::HeaderValue::from_static("image/png"),
        );
        assert!(
            tx_b.eval_phase3(StatusCode::OK, Version::HTTP_11, &resp_hdrs)
                .is_none()
        );
        assert!(!tx_b.is_response_body_processable());
        tx_b.finish_logging();

        // Site A produced an OCSF class_uid 4002 event; Site B produced none.
        let events = sink.snapshot();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].0, SiteId::new("site-a"));
        let val: serde_json::Value = serde_json::from_slice(&events[0].1).unwrap();
        assert_eq!(val["class_uid"], 4002);
    }
}
