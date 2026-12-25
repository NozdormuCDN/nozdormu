//! Dual-tier L7 `GatewayRouter`:
//! - **Tier 1 (zero-alloc fast path)**: Host exact/wildcard map -> Path `Exact` `FxHashMap` +
//!   segment-boundary compressed prefix radix tree (`PathPrefix`).
//! - **Tier 2 (full Gateway API matcher)**: SIMD `dredge::Database<Block>` multi-pattern regex path
//!   scanning plus method, header, and query parameter predicates with deterministic Gateway API
//!   precedence tie-breaking.

use std::collections::BTreeMap;
use std::sync::Arc;

use dredge::{Block, Compiler, Database, Pattern, PatternFlags, ScanControl, Scratch};
use http::{HeaderMap, Method, Uri};
use nozdormu_gateway_ir::{L7RouteSpec, PathMatch, RouteFeatureFlags};
use nozdormu_proto::{EdgeSiteConfig, TenantId, UpstreamPoolId};
use parking_lot::Mutex;
use rustc_hash::FxHashMap;

use crate::site_table::SiteTable;

const MAX_SCRATCH_POOL: usize = 32;

/// Path match specificity rank (higher wins).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum PathMatchRank {
    /// Regular expression path match.
    Regex = 1,
    /// Segment-boundary prefix match (`matched_prefix_len` breaks ties).
    Prefix = 2,
    /// Exact full-path match.
    Exact = 3,
}

/// Deterministic Gateway API route precedence key (higher `Ord` wins on specificity,
/// earlier `creation_timestamp` and lexicographically smaller `namespace/name` win tie-breaks).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RoutePrecedenceKey {
    /// Path match class (`Exact > Prefix > Regex`).
    pub path_rank: PathMatchRank,
    /// Matched prefix length in bytes (`0` for regex).
    pub path_len: usize,
    /// Number of header predicates in the matching rule.
    pub header_count: usize,
    /// Number of query parameter predicates in the matching rule.
    pub query_count: usize,
    /// Whether an explicit HTTP method predicate is present.
    pub has_method: bool,
    /// Creation timestamp in Unix seconds (earlier wins).
    pub creation_timestamp_unix: i64,
    /// Resource namespace (lexicographically smaller wins).
    pub namespace: String,
    /// Resource name (lexicographically smaller wins).
    pub name: String,
}

impl RoutePrecedenceKey {
    fn beats(&self, other: &Self) -> bool {
        (
            self.path_rank,
            self.path_len,
            self.header_count,
            self.query_count,
            self.has_method,
        )
            .cmp(&(
                other.path_rank,
                other.path_len,
                other.header_count,
                other.query_count,
                other.has_method,
            ))
            .then_with(|| {
                other
                    .creation_timestamp_unix
                    .cmp(&self.creation_timestamp_unix)
            })
            .then_with(|| other.namespace.cmp(&self.namespace))
            .then_with(|| other.name.cmp(&self.name))
            .is_gt()
    }
}

/// Compiled route entry shared across Tier 1 and Tier 2 matching tables.
#[derive(Debug)]
pub struct CompiledRoute {
    /// Original immutable Gateway IR route specification.
    pub spec: Arc<L7RouteSpec>,
    /// Legacy [`EdgeSiteConfig`] projection used by cache, WAF, and governance modules.
    pub site_projection: Arc<EdgeSiteConfig>,
    /// Pre-computed route feature bitmask.
    pub flags: RouteFeatureFlags,
}

/// Result returned by [`GatewayRouter::resolve_fast`] on Tier 1 zero-alloc fast path.
#[derive(Debug, Clone, Copy)]
pub struct FastRouteMatch<'a> {
    /// Winning compiled route.
    pub route: &'a Arc<CompiledRoute>,
    /// Length of the matched path prefix (`path.len()` for exact matches).
    pub matched_prefix_len: usize,
}

/// Result returned by [`GatewayRouter::resolve_full`] across both Tier 1 and Tier 2 matchers.
#[derive(Debug, Clone)]
pub struct FullRouteMatch {
    /// Winning compiled route.
    pub route: Arc<CompiledRoute>,
    /// Length of the matched path prefix (`0` for regex matches).
    pub matched_prefix_len: usize,
}

struct CompiledHeaderPred {
    name: String,
    value: String,
    is_regex: bool,
    regex: Option<Database<Block>>,
}

impl std::fmt::Debug for CompiledHeaderPred {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CompiledHeaderPred")
            .field("name", &self.name)
            .field("is_regex", &self.is_regex)
            .finish_non_exhaustive()
    }
}

struct CompiledQueryPred {
    name: String,
    value: String,
    is_regex: bool,
    regex: Option<Database<Block>>,
}

impl std::fmt::Debug for CompiledQueryPred {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CompiledQueryPred")
            .field("name", &self.name)
            .field("is_regex", &self.is_regex)
            .finish_non_exhaustive()
    }
}

#[derive(Debug)]
struct ComplexRouteRule {
    route: Arc<CompiledRoute>,
    precedence: RoutePrecedenceKey,
    method: Option<Method>,
    path_kind: ComplexPathKind,
    headers: Vec<CompiledHeaderPred>,
    query_params: Vec<CompiledQueryPred>,
}

#[derive(Debug)]
enum ComplexPathKind {
    Any,
    Exact(String),
    Prefix(String),
    RegexIdx(usize),
}

#[derive(Debug, Default)]
struct PrefixNode {
    route: Option<(Arc<CompiledRoute>, RoutePrecedenceKey, usize)>,
    children: BTreeMap<String, Self>,
}

/// Segment-boundary compressed prefix radix tree (`PathPrefix`).
///
/// Strictly enforces Gateway API semantics: prefix `"/foo"` matches `"/foo"`, `"/foo/"`, and
/// `"/foo/bar"`, and never matches `"/foobar"`.
#[derive(Debug, Default)]
struct PrefixRadixTree {
    root_catchall: Option<(Arc<CompiledRoute>, RoutePrecedenceKey)>,
    segments: BTreeMap<String, PrefixNode>,
}

impl PrefixRadixTree {
    fn insert(&mut self, raw_prefix: &str, route: Arc<CompiledRoute>, prec: RoutePrecedenceKey) {
        let trimmed = normalize_prefix(raw_prefix);
        if trimmed == "/" {
            let replace = self
                .root_catchall
                .as_ref()
                .is_none_or(|(_, cur)| prec.beats(cur));
            if replace {
                self.root_catchall = Some((route, prec));
            }
            return;
        }
        let segs: Vec<&str> = trimmed
            .trim_matches('/')
            .split('/')
            .filter(|s| !s.is_empty())
            .collect();
        if segs.is_empty() {
            let replace = self
                .root_catchall
                .as_ref()
                .is_none_or(|(_, cur)| prec.beats(cur));
            if replace {
                self.root_catchall = Some((route, prec));
            }
            return;
        }
        let matched_len = trimmed.len();
        let mut node = self.segments.entry(segs[0].to_owned()).or_default();
        for seg in segs.iter().skip(1) {
            node = node.children.entry((*seg).to_owned()).or_default();
        }
        let replace = node
            .route
            .as_ref()
            .is_none_or(|(_, cur, _)| prec.beats(cur));
        if replace {
            node.route = Some((route, prec, matched_len));
        }
    }

    fn longest_match(
        &self,
        path: &str,
    ) -> Option<(&Arc<CompiledRoute>, &RoutePrecedenceKey, usize)> {
        if !path.starts_with('/') {
            return None;
        }
        let mut best: Option<(&Arc<CompiledRoute>, &RoutePrecedenceKey, usize)> =
            self.root_catchall.as_ref().map(|(r, p)| (r, p, 1));
        let rest = &path[1..];
        if rest.is_empty() {
            return best;
        }
        let mut iter = rest.split('/');
        let Some(first) = iter.next().filter(|s| !s.is_empty()) else {
            return best;
        };
        let Some(mut node) = self.segments.get(first) else {
            return best;
        };
        if let Some((r, p, len)) = node.route.as_ref() {
            best = Some((r, p, *len));
        }
        for seg in iter {
            if seg.is_empty() {
                break;
            }
            let Some(next) = node.children.get(seg) else {
                break;
            };
            node = next;
            if let Some((r, p, len)) = node.route.as_ref() {
                best = Some((r, p, *len));
            }
        }
        best
    }
}

struct HostRouteTable {
    exact_paths: FxHashMap<String, (Arc<CompiledRoute>, RoutePrecedenceKey)>,
    prefix_radix: PrefixRadixTree,
    complex_routes: Vec<ComplexRouteRule>,
    regex_db: Option<Database<Block>>,
    regex_scratch_pool: Mutex<Vec<Scratch>>,
    has_complex: bool,
}

impl std::fmt::Debug for HostRouteTable {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HostRouteTable")
            .field("exact_paths", &self.exact_paths.len())
            .field("complex_routes", &self.complex_routes.len())
            .field("has_complex", &self.has_complex)
            .finish_non_exhaustive()
    }
}

impl HostRouteTable {
    fn new() -> Self {
        Self {
            exact_paths: FxHashMap::default(),
            prefix_radix: PrefixRadixTree::default(),
            complex_routes: Vec::new(),
            regex_db: None,
            regex_scratch_pool: Mutex::new(Vec::new()),
            has_complex: false,
        }
    }

    fn insert_exact(&mut self, path: &str, route: Arc<CompiledRoute>, prec: RoutePrecedenceKey) {
        let replace = self
            .exact_paths
            .get(path)
            .is_none_or(|(_, cur)| prec.beats(cur));
        if replace {
            self.exact_paths.insert(path.to_owned(), (route, prec));
        }
    }

    fn finalize(&mut self, regex_specs: &[(u32, String)]) -> Result<(), String> {
        self.has_complex = !self.complex_routes.is_empty();
        if !regex_specs.is_empty() {
            let patterns: Vec<Pattern<'_>> = regex_specs
                .iter()
                .map(|(id, expr)| Pattern::regex(*id, expr.as_str(), PatternFlags::SINGLEMATCH))
                .collect();
            let db = Compiler::new()
                .compile_block(&patterns)
                .map_err(|err| format!("failed to compile route path regexes: {err}"))?;
            self.regex_db = Some(db);
        }
        Ok(())
    }

    fn scan_regex_paths(&self, path: &[u8]) -> Vec<usize> {
        let Some(db) = &self.regex_db else {
            return Vec::new();
        };
        let mut scratch = self
            .regex_scratch_pool
            .lock()
            .pop()
            .unwrap_or_else(|| db.alloc_scratch());
        let mut hits = Vec::new();
        let _ = db.scan(path, &mut scratch, |m| {
            hits.push(usize::try_from(m.id.0).unwrap_or(usize::MAX));
            ScanControl::Continue
        });
        let mut pool = self.regex_scratch_pool.lock();
        if pool.len() < MAX_SCRATCH_POOL {
            pool.push(scratch);
        }
        hits
    }
}

#[derive(Debug, Default)]
struct HostTableSet {
    exact_hosts: FxHashMap<String, HostRouteTable>,
    wildcard_hosts: FxHashMap<String, HostRouteTable>,
    default_host: Option<HostRouteTable>,
}

impl HostTableSet {
    fn select_host_table(&self, normalized_host: &str) -> Option<&HostRouteTable> {
        if let Some(tbl) = self.exact_hosts.get(normalized_host) {
            return Some(tbl);
        }
        let mut rest = normalized_host;
        while let Some((label, parent)) = rest.split_once('.') {
            if !label.is_empty()
                && let Some(tbl) = self.wildcard_hosts.get(parent)
            {
                return Some(tbl);
            }
            rest = parent;
        }
        self.default_host.as_ref()
    }
}

#[derive(Default)]
struct HostSetBuilder {
    exact: FxHashMap<String, (HostRouteTable, Vec<(u32, String)>)>,
    wildcard: FxHashMap<String, (HostRouteTable, Vec<(u32, String)>)>,
    default: Option<(HostRouteTable, Vec<(u32, String)>)>,
}

impl HostSetBuilder {
    fn finalize(self) -> Result<HostTableSet, String> {
        let mut set = HostTableSet::default();
        for (h, (mut tbl, rx)) in self.exact {
            tbl.finalize(&rx)?;
            set.exact_hosts.insert(h, tbl);
        }
        for (h, (mut tbl, rx)) in self.wildcard {
            tbl.finalize(&rx)?;
            set.wildcard_hosts.insert(h, tbl);
        }
        if let Some((mut tbl, rx)) = self.default {
            tbl.finalize(&rx)?;
            set.default_host = Some(tbl);
        }
        Ok(set)
    }
}

/// Dual-tier immutable L7 Gateway Router.
#[derive(Debug, Default)]
pub struct GatewayRouter {
    port_tables: FxHashMap<u16, HostTableSet>,
    global_tables: HostTableSet,
    by_site_id: FxHashMap<String, Arc<EdgeSiteConfig>>,
    all_sites: Vec<EdgeSiteConfig>,
    any_direct_h1: bool,
    is_single_catchall_host_only: bool,
}

impl GatewayRouter {
    /// Creates an empty [`GatewayRouter`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns `true` if at least one compiled route is eligible for `direct_ingress_h1`.
    #[must_use]
    pub const fn any_direct_h1(&self) -> bool {
        self.any_direct_h1
    }

    /// Returns `true` when this router contains only host-level catch-all `PathPrefix("/")` rules
    /// with no complex predicates (enabling connection-local host-only route caching).
    #[must_use]
    pub const fn is_single_catchall_host_only(&self) -> bool {
        self.is_single_catchall_host_only
    }

    /// Returns all unique legacy [`EdgeSiteConfig`] projections registered in this router.
    #[must_use]
    pub fn all_sites(&self) -> Vec<EdgeSiteConfig> {
        self.all_sites.clone()
    }

    /// Looks up a projected [`EdgeSiteConfig`] by [`nozdormu_proto::SiteId`].
    #[must_use]
    pub fn find_site_by_id(&self, id: &nozdormu_proto::SiteId) -> Option<Arc<EdgeSiteConfig>> {
        self.by_site_id.get(id.as_str()).map(Arc::clone)
    }

    /// Projects a legacy host-only [`SiteTable`] into a [`GatewayRouter`].
    #[must_use]
    pub fn from_site_table(sites: &SiteTable) -> Self {
        let mut router = Self::new();
        let all = sites.all_sites();
        let mut by_host_tables_exact: FxHashMap<String, (HostRouteTable, Vec<(u32, String)>)> =
            FxHashMap::default();
        let mut by_host_tables_wc: FxHashMap<String, (HostRouteTable, Vec<(u32, String)>)> =
            FxHashMap::default();
        let mut default_pair: Option<(HostRouteTable, Vec<(u32, String)>)> = None;

        for site in &all {
            let site_arc = Arc::new(site.clone());
            router
                .by_site_id
                .insert(site.id.as_str().to_owned(), Arc::clone(&site_arc));
            let spec = Arc::new(site_to_l7_route(site));
            let route = Arc::new(CompiledRoute {
                flags: spec.flags,
                spec,
                site_projection: site_arc,
            });
            let prec = RoutePrecedenceKey {
                path_rank: PathMatchRank::Prefix,
                path_len: 1,
                header_count: 0,
                query_count: 0,
                has_method: false,
                creation_timestamp_unix: 0,
                namespace: site.tenant_id.as_str().to_owned(),
                name: site.id.as_str().to_owned(),
            };
            for host in &site.hosts {
                let norm = normalize_host(host);
                if norm == "*" {
                    let (tbl, _) =
                        default_pair.get_or_insert_with(|| (HostRouteTable::new(), Vec::new()));
                    tbl.prefix_radix
                        .insert("/", Arc::clone(&route), prec.clone());
                } else if let Some(base) = norm.strip_prefix("*.") {
                    if !base.is_empty() && !base.contains('*') {
                        let (tbl, _) = by_host_tables_wc
                            .entry(base.to_owned())
                            .or_insert_with(|| (HostRouteTable::new(), Vec::new()));
                        tbl.prefix_radix
                            .insert("/", Arc::clone(&route), prec.clone());
                    }
                } else if !norm.is_empty() {
                    let (tbl, _) = by_host_tables_exact
                        .entry(norm)
                        .or_insert_with(|| (HostRouteTable::new(), Vec::new()));
                    tbl.prefix_radix
                        .insert("/", Arc::clone(&route), prec.clone());
                }
            }
        }

        for (h, (mut tbl, rx)) in by_host_tables_exact {
            let _ = tbl.finalize(&rx);
            router.global_tables.exact_hosts.insert(h, tbl);
        }
        for (h, (mut tbl, rx)) in by_host_tables_wc {
            let _ = tbl.finalize(&rx);
            router.global_tables.wildcard_hosts.insert(h, tbl);
        }
        if let Some((mut tbl, rx)) = default_pair {
            let _ = tbl.finalize(&rx);
            router.global_tables.default_host = Some(tbl);
        }
        router.any_direct_h1 = !all.is_empty();
        router.is_single_catchall_host_only = true;
        router.all_sites = all;
        router
    }

    /// Compiles a full slice of Gateway IR [`L7RouteSpec`] entries into a dual-tier router.
    ///
    /// # Errors
    ///
    /// Returns an error string if any regular expression path, header, or query pattern fails
    /// compilation.
    #[allow(clippy::too_many_lines)]
    pub fn from_routes(routes: &[L7RouteSpec]) -> Result<Self, String> {
        let mut built = Self::new();
        let mut port_builders: FxHashMap<u16, HostSetBuilder> = FxHashMap::default();
        let mut global_builder = HostSetBuilder::default();

        let mut all_simple_catchall = true;
        let mut any_direct = false;

        for spec in routes {
            let site_proj = Arc::new(l7_route_to_site(spec));
            built
                .by_site_id
                .entry(spec.site_id.as_str().to_owned())
                .or_insert_with(|| Arc::clone(&site_proj));
            let spec_arc = Arc::new(spec.clone());
            let compiled = Arc::new(CompiledRoute {
                flags: spec.flags,
                spec: spec_arc,
                site_projection: site_proj,
            });
            if spec
                .flags
                .contains(nozdormu_gateway_ir::RouteFeatureFlags::DIRECT_H1_ELIGIBLE)
            {
                any_direct = true;
            }
            if spec.listener_port.is_some() {
                all_simple_catchall = false;
            }

            let set_builder = match spec.listener_port {
                Some(port) => port_builders.entry(port).or_default(),
                None => &mut global_builder,
            };

            let effective_matches = if spec.matches.is_empty() {
                vec![nozdormu_gateway_ir::RouteMatch::default()]
            } else {
                spec.matches.clone()
            };

            for m in &effective_matches {
                let hosts = if m.hostnames.is_empty() {
                    vec!["*".to_owned()]
                } else {
                    m.hostnames.clone()
                };
                let is_simple = m.method.is_none()
                    && m.headers.is_empty()
                    && m.query_params.is_empty()
                    && !matches!(m.path, Some(PathMatch::RegularExpression(_)));

                let is_root_path = match &m.path {
                    None => true,
                    Some(PathMatch::PathPrefix(p)) => p == "/",
                    _ => false,
                };
                if !is_simple || !is_root_path {
                    all_simple_catchall = false;
                }

                for raw_host in &hosts {
                    let norm = normalize_host(raw_host);
                    let target = if norm == "*" {
                        set_builder
                            .default
                            .get_or_insert_with(|| (HostRouteTable::new(), Vec::new()))
                    } else if let Some(base) = norm.strip_prefix("*.") {
                        if base.is_empty() || base.contains('*') {
                            continue;
                        }
                        set_builder
                            .wildcard
                            .entry(base.to_owned())
                            .or_insert_with(|| (HostRouteTable::new(), Vec::new()))
                    } else if !norm.is_empty() {
                        set_builder
                            .exact
                            .entry(norm)
                            .or_insert_with(|| (HostRouteTable::new(), Vec::new()))
                    } else {
                        continue;
                    };

                    if is_simple {
                        match &m.path {
                            Some(PathMatch::Exact(exact)) => {
                                let prec = RoutePrecedenceKey {
                                    path_rank: PathMatchRank::Exact,
                                    path_len: exact.len(),
                                    header_count: 0,
                                    query_count: 0,
                                    has_method: false,
                                    creation_timestamp_unix: spec.creation_timestamp_unix,
                                    namespace: spec.namespace.clone(),
                                    name: spec.name.clone(),
                                };
                                target.0.insert_exact(exact, Arc::clone(&compiled), prec);
                            }
                            Some(PathMatch::PathPrefix(prefix)) => {
                                let norm_p = normalize_prefix(prefix);
                                let prec = RoutePrecedenceKey {
                                    path_rank: PathMatchRank::Prefix,
                                    path_len: norm_p.len(),
                                    header_count: 0,
                                    query_count: 0,
                                    has_method: false,
                                    creation_timestamp_unix: spec.creation_timestamp_unix,
                                    namespace: spec.namespace.clone(),
                                    name: spec.name.clone(),
                                };
                                target
                                    .0
                                    .prefix_radix
                                    .insert(&norm_p, Arc::clone(&compiled), prec);
                            }
                            None => {
                                let prec = RoutePrecedenceKey {
                                    path_rank: PathMatchRank::Prefix,
                                    path_len: 1,
                                    header_count: 0,
                                    query_count: 0,
                                    has_method: false,
                                    creation_timestamp_unix: spec.creation_timestamp_unix,
                                    namespace: spec.namespace.clone(),
                                    name: spec.name.clone(),
                                };
                                target
                                    .0
                                    .prefix_radix
                                    .insert("/", Arc::clone(&compiled), prec);
                            }
                            Some(PathMatch::RegularExpression(_)) => {}
                        }
                    } else {
                        let (path_kind, path_rank, path_len) = match &m.path {
                            None => (ComplexPathKind::Any, PathMatchRank::Prefix, 1),
                            Some(PathMatch::Exact(e)) => (
                                ComplexPathKind::Exact(e.clone()),
                                PathMatchRank::Exact,
                                e.len(),
                            ),
                            Some(PathMatch::PathPrefix(p)) => {
                                let np = normalize_prefix(p);
                                let len = np.len();
                                (ComplexPathKind::Prefix(np), PathMatchRank::Prefix, len)
                            }
                            Some(PathMatch::RegularExpression(expr)) => {
                                let idx = target.1.len();
                                let idx_u32 = u32::try_from(idx)
                                    .map_err(|_| "too many regex routes".to_owned())?;
                                target.1.push((idx_u32, expr.clone()));
                                (ComplexPathKind::RegexIdx(idx), PathMatchRank::Regex, 0)
                            }
                        };
                        let method = m
                            .method
                            .as_deref()
                            .map(|s| {
                                Method::from_bytes(s.trim().to_ascii_uppercase().as_bytes())
                                    .map_err(|_| format!("invalid HTTP method `{s}`"))
                            })
                            .transpose()?;
                        let mut headers = Vec::with_capacity(m.headers.len());
                        for h in &m.headers {
                            let regex = if h.is_regex {
                                Some(compile_single_regex(&h.value)?)
                            } else {
                                None
                            };
                            headers.push(CompiledHeaderPred {
                                name: h.name.trim().to_ascii_lowercase(),
                                value: h.value.clone(),
                                is_regex: h.is_regex,
                                regex,
                            });
                        }
                        let mut query_params = Vec::with_capacity(m.query_params.len());
                        for q in &m.query_params {
                            let regex = if q.is_regex {
                                Some(compile_single_regex(&q.value)?)
                            } else {
                                None
                            };
                            query_params.push(CompiledQueryPred {
                                name: q.name.clone(),
                                value: q.value.clone(),
                                is_regex: q.is_regex,
                                regex,
                            });
                        }
                        let prec = RoutePrecedenceKey {
                            path_rank,
                            path_len,
                            header_count: headers.len(),
                            query_count: query_params.len(),
                            has_method: method.is_some(),
                            creation_timestamp_unix: spec.creation_timestamp_unix,
                            namespace: spec.namespace.clone(),
                            name: spec.name.clone(),
                        };
                        target.0.complex_routes.push(ComplexRouteRule {
                            route: Arc::clone(&compiled),
                            precedence: prec,
                            method,
                            path_kind,
                            headers,
                            query_params,
                        });
                    }
                }
            }
        }

        for (port, builder) in port_builders {
            built.port_tables.insert(port, builder.finalize()?);
        }
        built.global_tables = global_builder.finalize()?;
        built.all_sites = built.by_site_id.values().map(|s| (**s).clone()).collect();
        built.any_direct_h1 = any_direct;
        built.is_single_catchall_host_only = all_simple_catchall;
        Ok(built)
    }

    fn select_host_table(
        &self,
        listener_port: Option<u16>,
        normalized_host: &str,
    ) -> Option<&HostRouteTable> {
        if let Some(port) = listener_port
            && !self.port_tables.is_empty()
        {
            if let Some(set) = self.port_tables.get(&port) {
                return set.select_host_table(normalized_host);
            }
            return self.global_tables.select_host_table(normalized_host);
        }
        self.global_tables.select_host_table(normalized_host)
    }

    /// Zero-allocation Tier 1 lookup for `direct_ingress_h1`.
    ///
    /// Returns `None` if the matched host has Tier 2 complex predicates (signaling the caller to
    /// fall back losslessly to full evaluation via `PrefixedIo`).
    #[must_use]
    pub fn resolve_fast(
        &self,
        listener_port: Option<u16>,
        normalized_host: &str,
        path: &str,
    ) -> Option<FastRouteMatch<'_>> {
        let tbl = self.select_host_table(listener_port, normalized_host)?;
        if tbl.has_complex {
            return None;
        }
        if let Some((route, _)) = tbl.exact_paths.get(path) {
            return Some(FastRouteMatch {
                route,
                matched_prefix_len: path.len(),
            });
        }
        let (route, _, matched_prefix_len) = tbl.prefix_radix.longest_match(path)?;
        Some(FastRouteMatch {
            route,
            matched_prefix_len,
        })
    }

    /// Full two-tier lookup evaluating Tier 1 (`Exact` + segment `PathPrefix`) and Tier 2
    /// (`dredge` SIMD regex paths + method/header/query predicates) with deterministic Gateway
    /// API precedence.
    #[must_use]
    pub fn resolve_full(
        &self,
        listener_port: Option<u16>,
        normalized_host: &str,
        method: &Method,
        uri: &Uri,
        headers: &HeaderMap,
    ) -> Option<FullRouteMatch> {
        let tbl = self.select_host_table(listener_port, normalized_host)?;
        let path = uri.path();
        let query = uri.query().unwrap_or("");

        let mut best: Option<(&Arc<CompiledRoute>, &RoutePrecedenceKey, usize)> = None;

        if let Some((route, prec)) = tbl.exact_paths.get(path) {
            best = Some((route, prec, path.len()));
        }
        if let Some((route, prec, len)) = tbl.prefix_radix.longest_match(path)
            && best.is_none_or(|(_, cur, _)| prec.beats(cur))
        {
            best = Some((route, prec, len));
        }

        if tbl.has_complex {
            let regex_hits = tbl.scan_regex_paths(path.as_bytes());
            for rule in &tbl.complex_routes {
                if let Some(ref req_m) = rule.method
                    && req_m != method
                {
                    continue;
                }
                let matched_len = match &rule.path_kind {
                    ComplexPathKind::Any => 1,
                    ComplexPathKind::Exact(e) if path == e => e.len(),
                    ComplexPathKind::Prefix(p) if segment_prefix_matches(path, p) => p.len(),
                    ComplexPathKind::RegexIdx(idx) if regex_hits.contains(idx) => 0,
                    _ => continue,
                };
                if !headers_match(&rule.headers, headers) {
                    continue;
                }
                if !query_matches(&rule.query_params, query) {
                    continue;
                }
                if best.is_none_or(|(_, cur, _)| rule.precedence.beats(cur)) {
                    best = Some((&rule.route, &rule.precedence, matched_len));
                }
            }
        }

        best.map(|(route, _, matched_prefix_len)| FullRouteMatch {
            route: Arc::clone(route),
            matched_prefix_len,
        })
    }
}

fn compile_single_regex(pattern: &str) -> Result<Database<Block>, String> {
    Compiler::new()
        .compile_block(&[Pattern::regex(0, pattern, PatternFlags::SINGLEMATCH)])
        .map_err(|err| format!("invalid regex `{pattern}`: {err}"))
}

fn regex_matches_bytes(db: &Database<Block>, input: &[u8]) -> bool {
    let mut scratch = db.alloc_scratch();
    let mut matched = false;
    let _ = db.scan(input, &mut scratch, |_| {
        matched = true;
        ScanControl::Terminate
    });
    matched
}

fn headers_match(preds: &[CompiledHeaderPred], headers: &HeaderMap) -> bool {
    for pred in preds {
        let Some(val) = headers
            .get(pred.name.as_str())
            .and_then(|v| v.to_str().ok())
        else {
            return false;
        };
        if pred.is_regex {
            let Some(ref db) = pred.regex else {
                return false;
            };
            if !regex_matches_bytes(db, val.as_bytes()) {
                return false;
            }
        } else if val != pred.value {
            return false;
        }
    }
    true
}

fn query_matches(preds: &[CompiledQueryPred], query: &str) -> bool {
    if preds.is_empty() {
        return true;
    }
    for pred in preds {
        let found = query.split('&').find_map(|pair| {
            let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
            (k == pred.name).then_some(v)
        });
        let Some(val) = found else {
            return false;
        };
        if pred.is_regex {
            let Some(ref db) = pred.regex else {
                return false;
            };
            if !regex_matches_bytes(db, val.as_bytes()) {
                return false;
            }
        } else if val != pred.value {
            return false;
        }
    }
    true
}

fn segment_prefix_matches(path: &str, prefix: &str) -> bool {
    if prefix == "/" {
        return path.starts_with('/');
    }
    let Some(rest) = path.strip_prefix(prefix) else {
        return false;
    };
    rest.is_empty() || rest.starts_with('/')
}

fn normalize_prefix(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed == "/" {
        return "/".to_owned();
    }
    let with_slash = if trimmed.starts_with('/') {
        trimmed
    } else {
        return format!("/{}", trimmed.trim_end_matches('/'));
    };
    let no_trail = with_slash.trim_end_matches('/');
    if no_trail.is_empty() {
        "/".to_owned()
    } else {
        no_trail.to_owned()
    }
}

fn normalize_host(host: &str) -> String {
    let trimmed = host.trim();
    trimmed
        .strip_suffix('.')
        .unwrap_or(trimmed)
        .to_ascii_lowercase()
}

fn site_to_l7_route(site: &EdgeSiteConfig) -> L7RouteSpec {
    L7RouteSpec {
        id: nozdormu_gateway_ir::RouteId::new(format!("site:{}", site.id.as_str())),
        site_id: site.id.clone(),
        gateway_id: None,
        listener_port: None,
        namespace: site.tenant_id.as_str().to_owned(),
        name: site.id.as_str().to_owned(),
        creation_timestamp_unix: 0,
        is_grpc: false,
        matches: vec![nozdormu_gateway_ir::RouteMatch {
            hostnames: site.hosts.clone(),
            path: Some(PathMatch::PathPrefix("/".to_owned())),
            method: None,
            headers: Vec::new(),
            query_params: Vec::new(),
        }],
        filters: Vec::new(),
        backends: vec![nozdormu_gateway_ir::WeightedBackendRef {
            pool_id: site.upstream_pool.clone(),
            weight: 100,
            filters: Vec::new(),
        }],
        timeouts: None,
        retry: None,
        policy: nozdormu_gateway_ir::RouteFeaturePolicy {
            waf: site.waf.clone(),
            cache_policy: site.cache_policy.clone(),
            origin_shield_pool: site.origin_shield.clone(),
            compression: site.compression.clone(),
            acl: site.acl.clone(),
            rate_limit: site.rate_limit.clone(),
            url_auth: site.url_auth.clone(),
            edge_rules: site.rules.clone(),
            h3_alt_svc: site.h3_alt_svc,
            ..Default::default()
        },
        flags: RouteFeatureFlags::from_bits(RouteFeatureFlags::DIRECT_H1_ELIGIBLE),
    }
}

fn l7_route_to_site(route: &L7RouteSpec) -> EdgeSiteConfig {
    let primary_pool = route
        .backends
        .iter()
        .find(|b| b.weight > 0)
        .map_or_else(|| UpstreamPoolId::new("none"), |b| b.pool_id.clone());
    let mut hosts: Vec<String> = route
        .matches
        .iter()
        .flat_map(|m| m.hostnames.iter().cloned())
        .collect();
    if hosts.is_empty() {
        hosts.push("*".to_owned());
    }
    EdgeSiteConfig {
        id: route.site_id.clone(),
        tenant_id: TenantId::new(if route.namespace.is_empty() {
            "default".to_owned()
        } else {
            route.namespace.clone()
        }),
        hosts,
        upstream_pool: primary_pool,
        origin_shield: route
            .flags
            .contains(RouteFeatureFlags::ORIGIN_SHIELD)
            .then(|| route.policy.origin_shield_pool.clone())
            .flatten(),
        cache_policy: {
            let mut cp = route.policy.cache_policy.clone();
            cp.enabled = route.flags.contains(RouteFeatureFlags::CACHE_L1);
            cp
        },
        rules: route.policy.edge_rules.clone(),
        acl: route.policy.acl.clone(),
        rate_limit: route.policy.rate_limit.clone(),
        url_auth: route.policy.url_auth.clone(),
        compression: route.policy.compression.clone(),
        waf: route.policy.waf.clone(),
        h3_alt_svc: route.policy.h3_alt_svc,
    }
}

#[cfg(test)]
mod tests {
    use nozdormu_gateway_ir::{
        HeaderMatch, QueryParamMatch, RouteId, RouteMatch, WeightedBackendRef,
    };
    use nozdormu_proto::SiteId;

    use super::*;

    fn mk_route(id: &str, m: RouteMatch, ts: i64) -> L7RouteSpec {
        L7RouteSpec {
            id: RouteId::new(id),
            site_id: SiteId::new(id),
            gateway_id: None,
            listener_port: None,
            namespace: "default".to_owned(),
            name: id.to_owned(),
            creation_timestamp_unix: ts,
            is_grpc: false,
            matches: vec![m],
            filters: Vec::new(),
            backends: vec![WeightedBackendRef {
                pool_id: UpstreamPoolId::new(id),
                weight: 1,
                filters: Vec::new(),
            }],
            timeouts: None,
            retry: None,
            policy: nozdormu_gateway_ir::RouteFeaturePolicy::default(),
            flags: RouteFeatureFlags::from_bits(RouteFeatureFlags::DIRECT_H1_ELIGIBLE),
        }
    }

    #[test]
    fn segment_boundary_prefix_and_exact_precedence() {
        let r_root = mk_route(
            "root",
            RouteMatch {
                hostnames: vec!["gw.local".to_owned()],
                path: Some(PathMatch::PathPrefix("/".to_owned())),
                ..Default::default()
            },
            10,
        );
        let r_foo = mk_route(
            "foo",
            RouteMatch {
                hostnames: vec!["gw.local".to_owned()],
                path: Some(PathMatch::PathPrefix("/foo".to_owned())),
                ..Default::default()
            },
            10,
        );
        let r_exact = mk_route(
            "foo-exact",
            RouteMatch {
                hostnames: vec!["gw.local".to_owned()],
                path: Some(PathMatch::Exact("/foo/bar".to_owned())),
                ..Default::default()
            },
            10,
        );
        let router = GatewayRouter::from_routes(&[r_root, r_foo, r_exact]).expect("compile");

        assert_eq!(
            router
                .resolve_fast(None, "gw.local", "/foo")
                .expect("match")
                .route
                .spec
                .id
                .as_str(),
            "foo"
        );
        assert_eq!(
            router
                .resolve_fast(None, "gw.local", "/foo/baz")
                .expect("match")
                .route
                .spec
                .id
                .as_str(),
            "foo"
        );
        // Segment boundary: /foobar MUST NOT match /foo!
        assert_eq!(
            router
                .resolve_fast(None, "gw.local", "/foobar")
                .expect("match")
                .route
                .spec
                .id
                .as_str(),
            "root"
        );
        // Exact beats prefix!
        assert_eq!(
            router
                .resolve_fast(None, "gw.local", "/foo/bar")
                .expect("match")
                .route
                .spec
                .id
                .as_str(),
            "foo-exact"
        );
    }

    #[test]
    fn complex_regex_header_query_method_and_tiebreak_precedence() {
        let r_rx = mk_route(
            "regex",
            RouteMatch {
                hostnames: vec!["api.local".to_owned()],
                path: Some(PathMatch::RegularExpression(r"^/v[0-9]+/items".to_owned())),
                ..Default::default()
            },
            10,
        );
        let r_hdr = mk_route(
            "hdr",
            RouteMatch {
                hostnames: vec!["api.local".to_owned()],
                path: Some(PathMatch::PathPrefix("/v1".to_owned())),
                headers: vec![HeaderMatch {
                    name: "x-canary".to_owned(),
                    value: "true".to_owned(),
                    is_regex: false,
                }],
                query_params: vec![QueryParamMatch {
                    name: "env".to_owned(),
                    value: "beta".to_owned(),
                    is_regex: false,
                }],
                method: Some("POST".to_owned()),
            },
            20,
        );
        let r_prefix = mk_route(
            "prefix",
            RouteMatch {
                hostnames: vec!["api.local".to_owned()],
                path: Some(PathMatch::PathPrefix("/v1".to_owned())),
                ..Default::default()
            },
            5,
        );
        let router = GatewayRouter::from_routes(&[r_rx, r_hdr, r_prefix]).expect("compile");

        // Fast path defers because host has complex rules.
        assert!(
            router
                .resolve_fast(None, "api.local", "/v1/items")
                .is_none()
        );

        let mut hdrs = HeaderMap::new();
        hdrs.insert("x-canary", http::HeaderValue::from_static("true"));
        let uri: Uri = "/v1/items?env=beta".parse().expect("uri");
        assert_eq!(
            router
                .resolve_full(None, "api.local", &Method::POST, &uri, &hdrs)
                .expect("match")
                .route
                .spec
                .id
                .as_str(),
            "hdr"
        );
        // Without header/query, prefix beats regex.
        assert_eq!(
            router
                .resolve_full(
                    None,
                    "api.local",
                    &Method::GET,
                    &"/v1/items".parse().expect("uri"),
                    &HeaderMap::new()
                )
                .expect("match")
                .route
                .spec
                .id
                .as_str(),
            "prefix"
        );
        // /v2/items matches regex!
        assert_eq!(
            router
                .resolve_full(
                    None,
                    "api.local",
                    &Method::GET,
                    &"/v2/items".parse().expect("uri"),
                    &HeaderMap::new()
                )
                .expect("match")
                .route
                .spec
                .id
                .as_str(),
            "regex"
        );
    }

    #[test]
    fn listener_port_isolation_and_multilevel_wildcard() {
        let mut r_p1 = mk_route(
            "gw1",
            RouteMatch {
                hostnames: vec!["*.bar.com".to_owned()],
                path: Some(PathMatch::PathPrefix("/".to_owned())),
                ..Default::default()
            },
            1,
        );
        r_p1.listener_port = Some(20001);
        let mut r_p2 = mk_route(
            "gw2",
            RouteMatch {
                hostnames: vec!["*.sub.bar.com".to_owned()],
                path: Some(PathMatch::PathPrefix("/".to_owned())),
                ..Default::default()
            },
            1,
        );
        r_p2.listener_port = Some(20002);
        let router = GatewayRouter::from_routes(&[r_p1, r_p2]).expect("compile");

        // Multi-level wildcard matches on its own port.
        assert_eq!(
            router
                .resolve_fast(Some(20001), "multiple.prefixes.bar.com", "/")
                .expect("match")
                .route
                .spec
                .id
                .as_str(),
            "gw1"
        );
        // Port 20002 does NOT see port 20001's route.
        assert!(
            router
                .resolve_fast(Some(20002), "foo.bar.com", "/")
                .is_none()
        );
        assert_eq!(
            router
                .resolve_fast(Some(20002), "a.sub.bar.com", "/")
                .expect("match")
                .route
                .spec
                .id
                .as_str(),
            "gw2"
        );
    }
}
