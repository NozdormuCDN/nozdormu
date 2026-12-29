//! Multi-pattern edge rule engine powered by `dredge` and `dredge-chimera`.

use std::collections::BTreeSet;

use dredge::chimera::{
    CaptureEvent, CaptureMode, CaptureSpan, ChimeraCompiler, ChimeraDatabase, ChimeraPattern,
    ChimeraScratch,
};
use dredge::{Block, Compiler, Database, MatchEvent, Pattern, PatternFlags, ScanControl, Scratch};

/// Executes a single non-generic `dredge::Database<Block>::scan` invocation across the
/// workspace so downstream crates do not repeatedly monomorphize `dredge`'s multi-engine
/// dispatcher.
#[inline(never)]
pub fn dredge_scan_block(
    db: &Database<Block>,
    data: &[u8],
    scratch: &mut Scratch,
    on_match: &mut dyn FnMut(MatchEvent) -> ScanControl,
) {
    let _ = db.scan(data, scratch, on_match);
}
use http::header::{HeaderName, HeaderValue};
use http::{StatusCode, Uri};
use nozdormu_proto::{EdgeRuleAction, EdgeRuleConfig};
use parking_lot::Mutex;

use crate::error::RulesError;

const MAX_SCRATCH_POOL: usize = 64;
type ChimeraHits = Vec<(usize, Vec<Option<CaptureSpan>>)>;

#[derive(Debug, Clone)]
enum CompiledAction {
    RewritePath {
        template: String,
    },
    Redirect {
        status: StatusCode,
        location_template: String,
    },
    SetRequestHeader {
        name: HeaderName,
        value: HeaderValue,
    },
    SetResponseHeader {
        name: HeaderName,
        value: HeaderValue,
    },
    OverrideCacheTtl {
        ttl_secs: u64,
    },
    BypassCache,
}

#[derive(Debug, Clone)]
struct CompiledRuleMeta {
    id: u32,
    match_host: Option<String>,
    action: CompiledAction,
    uses_chimera: bool,
}

/// Output mutations and routing directives produced by [`EdgeRuleEngine::evaluate`].
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct RuleEvalOutcome {
    /// If set, immediately respond with an HTTP redirect (`status`, `Location`).
    pub redirect: Option<(StatusCode, String)>,
    /// Rewritten URI if one or more `RewritePath` rules matched.
    pub rewritten_uri: Option<Uri>,
    /// Request headers to insert/overwrite before upstream forwarding.
    pub set_request_headers: Vec<(HeaderName, HeaderValue)>,
    /// Response headers to insert/overwrite before returning to client.
    pub set_response_headers: Vec<(HeaderName, HeaderValue)>,
    /// Optional cache TTL override in seconds.
    pub override_cache_ttl_secs: Option<u64>,
    /// Whether edge caching must be bypassed for this request.
    pub bypass_cache: bool,
}

/// Compiled per-site multi-pattern edge rule engine using `dredge::Database<Block>` for
/// high-speed multi-pattern matching and `dredge::chimera::ChimeraDatabase` for `$0`..`$9`
/// capture-group rewrites and redirects.
pub struct EdgeRuleEngine {
    rules: Vec<CompiledRuleMeta>,
    block_db: Option<Database<Block>>,
    block_scratch_pool: Mutex<Vec<Scratch>>,
    chimera_db: Option<ChimeraDatabase>,
    chimera_scratch_pool: Mutex<Vec<ChimeraScratch>>,
}

impl std::fmt::Debug for EdgeRuleEngine {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EdgeRuleEngine")
            .field("rule_count", &self.rules.len())
            .field("has_block_db", &self.block_db.is_some())
            .field("has_chimera_db", &self.chimera_db.is_some())
            .finish_non_exhaustive()
    }
}

impl EdgeRuleEngine {
    /// Compiles a slice of [`EdgeRuleConfig`] into `dredge` + `dredge-chimera` databases sorted
    /// by `(priority, id)`.
    ///
    /// # Errors
    ///
    /// Returns [`RulesError`] if any regex pattern or header name/value fails validation.
    pub fn compile(configs: &[EdgeRuleConfig]) -> Result<Self, RulesError> {
        if configs.is_empty() {
            return Ok(Self {
                rules: Vec::new(),
                block_db: None,
                block_scratch_pool: Mutex::new(Vec::new()),
                chimera_db: None,
                chimera_scratch_pool: Mutex::new(Vec::new()),
            });
        }

        let mut sorted = configs.to_vec();
        sorted.sort_by_key(|r| (r.priority, r.id));

        let mut rules = Vec::with_capacity(sorted.len());
        let mut block_specs: Vec<(u32, String, PatternFlags)> = Vec::new();
        let mut chimera_specs: Vec<(u32, String, PatternFlags)> = Vec::new();

        for (idx, cfg) in sorted.into_iter().enumerate() {
            let idx_u32 = u32::try_from(idx).map_err(|_| RulesError::RuleCompile {
                rule_id: cfg.id,
                pattern: cfg.path_regex.clone(),
                reason: "too many rules in site".to_owned(),
            })?;

            let mut flags = PatternFlags::SINGLEMATCH;
            if cfg.caseless {
                flags |= PatternFlags::CASELESS;
            }

            let (action, needs_captures) = compile_action(cfg.id, cfg.action)?;

            // Verify whether `dredge::Compiler::compile_block` supports this pattern cleanly;
            // capture rules always go into `ChimeraDatabase`, and non-capture rules go into
            // `dredge::Database<Block>` (falling back to `ChimeraDatabase` only if a pattern uses
            // PCRE lookaround/backreferences).
            let use_chimera = if needs_captures {
                true
            } else {
                let probe = [Pattern::regex(idx_u32, &cfg.path_regex, flags)];
                Compiler::new().compile_block(&probe).is_err()
            };

            if use_chimera {
                chimera_specs.push((idx_u32, cfg.path_regex.clone(), flags));
            } else {
                block_specs.push((idx_u32, cfg.path_regex.clone(), flags));
            }

            rules.push(CompiledRuleMeta {
                id: cfg.id,
                match_host: cfg.match_host.map(|h| {
                    h.trim()
                        .strip_suffix('.')
                        .unwrap_or(h.trim())
                        .to_ascii_lowercase()
                }),
                action,
                uses_chimera: use_chimera,
            });
        }

        let block_db = if block_specs.is_empty() {
            None
        } else {
            let patterns: Vec<Pattern<'_>> = block_specs
                .iter()
                .map(|(idx, expr, flags)| Pattern::regex(*idx, expr.as_str(), *flags))
                .collect();
            Some(Compiler::new().compile_block(&patterns).map_err(|err| {
                RulesError::RuleCompile {
                    rule_id: rules[block_specs[0].0 as usize].id,
                    pattern: block_specs[0].1.clone(),
                    reason: err.to_string(),
                }
            })?)
        };

        let chimera_db = if chimera_specs.is_empty() {
            None
        } else {
            let patterns: Vec<ChimeraPattern<'_>> = chimera_specs
                .iter()
                .map(|(idx, expr, flags)| ChimeraPattern::new(*idx, expr.as_str(), *flags))
                .collect();
            Some(
                ChimeraCompiler::new(CaptureMode::Groups)
                    .compile(&patterns)
                    .map_err(|err| RulesError::RuleCompile {
                        rule_id: rules[chimera_specs[0].0 as usize].id,
                        pattern: chimera_specs[0].1.clone(),
                        reason: err.to_string(),
                    })?,
            )
        };

        Ok(Self {
            rules,
            block_db,
            block_scratch_pool: Mutex::new(Vec::new()),
            chimera_db,
            chimera_scratch_pool: Mutex::new(Vec::new()),
        })
    }

    /// Returns `true` if this engine contains zero compiled rules.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.rules.is_empty()
    }

    /// Evaluates all compiled rules in `(priority, id)` order against `(host, uri)`.
    #[allow(clippy::too_many_lines)]
    #[must_use]
    pub fn evaluate(&self, host: &str, uri: &Uri) -> RuleEvalOutcome {
        let mut outcome = RuleEvalOutcome::default();
        if self.rules.is_empty() {
            return outcome;
        }

        let norm_host = host
            .trim()
            .strip_suffix('.')
            .unwrap_or(host.trim())
            .to_ascii_lowercase();
        let mut current_path = uri.path().to_owned();
        let mut current_query = uri.query().map(str::to_owned);
        let mut cursor = 0usize;
        let mut path_changed = false;

        while cursor < self.rules.len() {
            let (block_hits, chimera_hits) = self.scan_path(current_path.as_bytes());
            let mut matched_indices: BTreeSet<usize> = BTreeSet::new();
            for idx in block_hits {
                if idx >= cursor {
                    matched_indices.insert(idx);
                }
            }
            for (idx, _) in &chimera_hits {
                if *idx >= cursor {
                    matched_indices.insert(*idx);
                }
            }

            if matched_indices.is_empty() {
                break;
            }

            let mut re_scan_needed = false;
            for idx in matched_indices {
                let rule = &self.rules[idx];
                if !host_matches(rule.match_host.as_deref(), &norm_host) {
                    continue;
                }

                let captures: &[Option<CaptureSpan>] = if rule.uses_chimera {
                    chimera_hits
                        .iter()
                        .find(|(c_idx, _)| *c_idx == idx)
                        .map_or(&[][..], |(_, spans)| spans.as_slice())
                } else {
                    &[]
                };

                match &rule.action {
                    CompiledAction::Redirect {
                        status,
                        location_template,
                    } => {
                        let location = expand_capture_template(
                            location_template,
                            current_path.as_bytes(),
                            captures,
                        );
                        outcome.redirect = Some((*status, location));
                        if path_changed {
                            outcome.rewritten_uri =
                                build_uri(&current_path, current_query.as_deref());
                        }
                        return outcome;
                    }
                    CompiledAction::RewritePath { template } => {
                        let replaced =
                            expand_capture_template(template, current_path.as_bytes(), captures);
                        if let Some((new_path, new_query)) = replaced.split_once('?') {
                            current_path = ensure_leading_slash(new_path);
                            current_query = if new_query.is_empty() {
                                None
                            } else {
                                Some(new_query.to_owned())
                            };
                        } else {
                            current_path = ensure_leading_slash(&replaced);
                        }
                        path_changed = true;
                        cursor = idx + 1;
                        re_scan_needed = true;
                        break;
                    }
                    CompiledAction::SetRequestHeader { name, value } => {
                        outcome
                            .set_request_headers
                            .push((name.clone(), value.clone()));
                    }
                    CompiledAction::SetResponseHeader { name, value } => {
                        outcome
                            .set_response_headers
                            .push((name.clone(), value.clone()));
                    }
                    CompiledAction::OverrideCacheTtl { ttl_secs } => {
                        outcome.override_cache_ttl_secs = Some(*ttl_secs);
                    }
                    CompiledAction::BypassCache => {
                        outcome.bypass_cache = true;
                    }
                }
            }

            if !re_scan_needed {
                break;
            }
        }

        if path_changed {
            outcome.rewritten_uri = build_uri(&current_path, current_query.as_deref());
        }
        outcome
    }

    fn scan_path(&self, path: &[u8]) -> (Vec<usize>, ChimeraHits) {
        let mut block_hits = Vec::new();
        if let Some(db) = &self.block_db {
            let mut scratch = self
                .block_scratch_pool
                .lock()
                .pop()
                .unwrap_or_else(|| db.alloc_scratch());
            dredge_scan_block(db, path, &mut scratch, &mut |ev| {
                block_hits.push(ev.id.0 as usize);
                ScanControl::Continue
            });
            let mut pool = self.block_scratch_pool.lock();
            if pool.len() < MAX_SCRATCH_POOL {
                pool.push(scratch);
            }
        }

        let mut chimera_hits: Vec<(usize, Vec<Option<CaptureSpan>>)> = Vec::new();
        if let Some(cdb) = &self.chimera_db {
            let mut scratch = self
                .chimera_scratch_pool
                .lock()
                .pop()
                .unwrap_or_else(|| cdb.alloc_scratch());
            let _ = cdb.scan(path, &mut scratch, |ev: CaptureEvent<'_>| {
                let rule_idx = ev.id.0 as usize;
                if !chimera_hits.iter().any(|(i, _)| *i == rule_idx) {
                    chimera_hits.push((rule_idx, ev.captures.to_vec()));
                }
                ScanControl::Continue
            });
            let mut pool = self.chimera_scratch_pool.lock();
            if pool.len() < MAX_SCRATCH_POOL {
                pool.push(scratch);
            }
        }

        (block_hits, chimera_hits)
    }
}

fn compile_action(
    rule_id: u32,
    action: EdgeRuleAction,
) -> Result<(CompiledAction, bool), RulesError> {
    match action {
        EdgeRuleAction::RewritePath { template } => {
            Ok((CompiledAction::RewritePath { template }, true))
        }
        EdgeRuleAction::Redirect {
            status,
            location_template,
        } => {
            let sc = StatusCode::from_u16(status)
                .ok()
                .filter(StatusCode::is_redirection)
                .unwrap_or(StatusCode::FOUND);
            Ok((
                CompiledAction::Redirect {
                    status: sc,
                    location_template,
                },
                true,
            ))
        }
        EdgeRuleAction::SetRequestHeader { name, value } => {
            let hn = HeaderName::from_bytes(name.as_bytes()).map_err(|err| {
                RulesError::InvalidHeader {
                    rule_id,
                    name: name.clone(),
                    reason: err.to_string(),
                }
            })?;
            let hv = HeaderValue::from_str(&value).map_err(|err| RulesError::InvalidHeader {
                rule_id,
                name,
                reason: err.to_string(),
            })?;
            Ok((
                CompiledAction::SetRequestHeader {
                    name: hn,
                    value: hv,
                },
                false,
            ))
        }
        EdgeRuleAction::SetResponseHeader { name, value } => {
            let hn = HeaderName::from_bytes(name.as_bytes()).map_err(|err| {
                RulesError::InvalidHeader {
                    rule_id,
                    name: name.clone(),
                    reason: err.to_string(),
                }
            })?;
            let hv = HeaderValue::from_str(&value).map_err(|err| RulesError::InvalidHeader {
                rule_id,
                name,
                reason: err.to_string(),
            })?;
            Ok((
                CompiledAction::SetResponseHeader {
                    name: hn,
                    value: hv,
                },
                false,
            ))
        }
        EdgeRuleAction::OverrideCacheTtl { ttl_secs } => {
            Ok((CompiledAction::OverrideCacheTtl { ttl_secs }, false))
        }
        EdgeRuleAction::BypassCache => Ok((CompiledAction::BypassCache, false)),
    }
}

fn host_matches(pattern: Option<&str>, host: &str) -> bool {
    let Some(pat) = pattern else {
        return true;
    };
    if pat == "*" || pat == host {
        return true;
    }
    if let Some(base) = pat.strip_prefix("*.")
        && let Some((label, parent)) = host.split_once('.')
    {
        return !label.is_empty() && parent == base;
    }
    false
}

fn expand_capture_template(
    template: &str,
    input: &[u8],
    captures: &[Option<CaptureSpan>],
) -> String {
    let mut out = String::with_capacity(template.len());
    let bytes = template.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'$' && i + 1 < bytes.len() {
            let next = bytes[i + 1];
            if next == b'$' {
                out.push('$');
                i += 2;
                continue;
            }
            if next.is_ascii_digit() {
                let grp = (next - b'0') as usize;
                if let Some(Some(span)) = captures.get(grp) {
                    let start = usize::try_from(span.start).unwrap_or(0).min(input.len());
                    let end = usize::try_from(span.end).unwrap_or(0).min(input.len());
                    if start <= end {
                        out.push_str(&String::from_utf8_lossy(&input[start..end]));
                    }
                }
                i += 2;
                continue;
            }
        }
        if let Some(ch) = template[i..].chars().next() {
            out.push(ch);
            i += ch.len_utf8();
        } else {
            break;
        }
    }
    out
}

fn ensure_leading_slash(path: &str) -> String {
    if path.starts_with('/') {
        path.to_owned()
    } else {
        format!("/{path}")
    }
}

fn build_uri(path: &str, query: Option<&str>) -> Option<Uri> {
    let combined = match query {
        Some(q) if !q.is_empty() => format!("{path}?{q}"),
        _ => path.to_owned(),
    };
    combined.parse::<Uri>().ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compiles_dredge_and_chimera_rules_with_priority_host_and_captures() {
        let rules = vec![
            EdgeRuleConfig {
                id: 20,
                priority: 20,
                match_host: None,
                path_regex: "^/v2/items/.*$".to_owned(),
                caseless: false,
                action: EdgeRuleAction::SetRequestHeader {
                    name: "x-api-version".to_owned(),
                    value: "v2".to_owned(),
                },
            },
            EdgeRuleConfig {
                id: 10,
                priority: 10,
                match_host: Some("api.example.com".to_owned()),
                path_regex: "^/v1/legacy/(.*)$".to_owned(),
                caseless: true,
                action: EdgeRuleAction::RewritePath {
                    template: "/v2/items/$1".to_owned(),
                },
            },
            EdgeRuleConfig {
                id: 30,
                priority: 30,
                match_host: None,
                path_regex: "^/v2/items/secret".to_owned(),
                caseless: false,
                action: EdgeRuleAction::BypassCache,
            },
            EdgeRuleConfig {
                id: 5,
                priority: 5,
                match_host: Some("*.example.com".to_owned()),
                path_regex: "^/moved/(.*)$".to_owned(),
                caseless: false,
                action: EdgeRuleAction::Redirect {
                    status: 301,
                    location_template: "https://cdn.example.com/new/$1".to_owned(),
                },
            },
        ];

        let engine = EdgeRuleEngine::compile(&rules).unwrap();

        let uri1: Uri = "/V1/LEGACY/secret?page=2".parse().unwrap();
        let out1 = engine.evaluate("api.example.com", &uri1);
        assert_eq!(
            out1.rewritten_uri
                .as_ref()
                .map(ToString::to_string)
                .as_deref(),
            Some("/v2/items/secret?page=2")
        );
        assert!(out1.bypass_cache);
        assert_eq!(out1.set_request_headers.len(), 1);
        assert_eq!(out1.set_request_headers[0].0.as_str(), "x-api-version");
        assert_eq!(out1.set_request_headers[0].1.to_str().unwrap(), "v2");

        let uri2: Uri = "/moved/docs/guide".parse().unwrap();
        let out2 = engine.evaluate("sub.example.com", &uri2);
        assert_eq!(
            out2.redirect,
            Some((
                StatusCode::MOVED_PERMANENTLY,
                "https://cdn.example.com/new/docs/guide".to_owned()
            ))
        );
    }
}
