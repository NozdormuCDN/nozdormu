//! Workspace dependency, proprietary license, git source, and manifest policy verification.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};

use serde::Deserialize;

use crate::step::{Step, report, workspace_root};
use crate::task_error::TaskError;

const ALLOWED_SYS_CRATES: &[&str] = &["aws-lc-sys", "linux-raw-sys"];
const CRATES_IO: &str = "registry+https://github.com/rust-lang/crates.io-index";
const ZEPHRYS_GIT_PREFIX: &str = "git+ssh://git@github.com/NozdormuCDN/zephrys.git";
const DREDGE_GIT_PREFIX: &str = "git+ssh://git@github.com/NozdormuCDN/dredge.git";

const ZEPHRYS_CRATES: &[&str] = &["zephrys", "zephrys-injection", "zephrys-semantic"];
const FIRST_PARTY_MITNC_CRATES: &[&str] = &[
    "dredge-ng",
    "dredge-simd",
    "dredge-syntax",
    "dredge-chimera",
    "lers-acme",
    "windlord",
];

const DNS_WORKSPACE_CRATES: &[&str] = &[
    "nozdormu-dns",
    "nozdormu-dns-wire",
    "nozdormu-dns-geo",
    "nozdormu-dns-dnssec",
    "nozdormu-dns-gslb",
    "nozdormu-dns-server",
    "nozdormu-dns-agent",
    "nozdormu-dns-k8s",
];

const ALWAYS_BANNED_CRATES: &[&str] = &[
    "openssl",
    "openssl-sys",
    "ring",
    "rsa",
    "native-tls",
    "rustls-pemfile",
    "prost-build",
    "tonic-build",
    "protoc",
    "protoc-bin-vendored",
    "protoc-gen-prost",
    "libz-sys",
    "libz-ng-sys",
    "pq-sys",
    "sqlite3-sys",
    "libsqlite3-sys",
    "zstd-sys",
    "bzip2-sys",
    "curl-sys",
    "libmaxminddb",
    "libmaxminddb-sys",
    "maxminddb",
    "maxminddb-sys",
];

/// Third-party DNS crates forbidden on `nozdormu-dns*` production (`normal` + `build`) edges.
/// `nozdormu-ctrl-acme` legitimately pulls `hickory-resolver` via `lers-acme` (`dns` feature), so
/// this check is scoped to `DNS_WORKSPACE_CRATES` rather than the entire monorepo.
const PROD_ONLY_BANNED_CRATES: &[&str] = &[
    "hickory-net",
    "hickory-proto",
    "hickory-server",
    "hickory-resolver",
    "hickory-client",
    "trust-dns-net",
    "trust-dns-proto",
    "trust-dns-server",
    "trust-dns-resolver",
    "trust-dns-client",
];

#[derive(Debug, Deserialize)]
struct CargoMetadata {
    packages: Vec<MetadataPackage>,
    workspace_members: Vec<String>,
    resolve: Option<MetadataResolve>,
}

#[derive(Debug, Deserialize)]
struct MetadataResolve {
    nodes: Vec<MetadataNode>,
}

#[derive(Debug, Deserialize)]
struct MetadataNode {
    id: String,
    dependencies: Vec<String>,
}

#[derive(Debug, Deserialize)]
struct MetadataPackage {
    id: String,
    name: String,
    version: String,
    source: Option<String>,
    edition: String,
    rust_version: Option<String>,
    license: Option<String>,
    publish: Option<Vec<String>>,
    manifest_path: PathBuf,
}

#[derive(Debug, Deserialize)]
struct DenyConfig {
    licenses: DenyLicenses,
    bans: DenyBans,
    sources: Option<DenySources>,
}

#[derive(Debug, Deserialize)]
struct DenyLicenses {
    allow: Vec<String>,
}

#[derive(Debug, Deserialize)]
struct DenyBans {
    deny: Vec<DenyBanEntry>,
}

#[derive(Debug, Deserialize)]
struct DenyBanEntry {
    #[serde(rename = "crate")]
    crate_name: String,
}

#[derive(Debug, Deserialize)]
struct DenySources {
    #[serde(rename = "allow-git", default)]
    allow_git: Vec<String>,
}

#[derive(Debug, Deserialize)]
struct RootManifest {
    workspace: Option<WorkspaceSection>,
}

#[derive(Debug, Deserialize)]
struct WorkspaceSection {
    package: Option<WorkspacePackageMeta>,
    lints: Option<LintsTable>,
}

#[derive(Debug, Deserialize)]
struct WorkspacePackageMeta {
    license: Option<String>,
    #[serde(rename = "license-file")]
    license_file: Option<String>,
}

#[derive(Debug, Deserialize)]
struct MemberManifest {
    lints: Option<MemberLints>,
}

#[derive(Debug, Deserialize)]
struct MemberLints {
    workspace: Option<bool>,
    rust: Option<HashMap<String, toml::Value>>,
}

#[derive(Debug, Deserialize)]
struct LintsTable {
    rust: Option<HashMap<String, toml::Value>>,
}

/// Returns the package names of all members belonging to this workspace (excluding external
/// dependencies).
pub(crate) fn workspace_member_names() -> Result<Vec<String>, TaskError> {
    let metadata_json =
        Step::cargo(["metadata", "--no-deps", "--format-version", "1"]).output_stdout()?;
    let metadata: CargoMetadata =
        serde_json::from_str(&metadata_json).map_err(|source| TaskError::Json {
            context: "cargo metadata --no-deps",
            source,
        })?;
    let packages_by_id: HashMap<&str, &MetadataPackage> = metadata
        .packages
        .iter()
        .map(|pkg| (pkg.id.as_str(), pkg))
        .collect();
    let mut names = Vec::with_capacity(metadata.workspace_members.len());
    for member_id in &metadata.workspace_members {
        if let Some(pkg) = packages_by_id.get(member_id.as_str()) {
            names.push(pkg.name.clone());
        }
    }
    names.sort();
    Ok(names)
}

/// Runs `cargo metadata --format-version 1 --all-features --filter-platform <host_triple>` and
/// verifies all proprietary, dependency, git-source, and DNS-purity policies.
pub(crate) fn verify_workspace_and_deps() -> Result<(), TaskError> {
    let host_triple = detect_host_triple()?;
    report(format_args!(
        "policy: checking target platform `{host_triple}`"
    ));

    let root = workspace_root();
    let deny_cfg = load_deny_config(&root.join("deny.toml"))?;
    let allow_git = deny_cfg.sources.map(|s| s.allow_git).unwrap_or_default();
    let root_forbids_unsafe = check_root_unsafe_forbid(&root.join("Cargo.toml"))?;

    let mut violations = Vec::new();
    check_proprietary_license_files(root, &mut violations)?;
    check_no_external_path_deps(root, &mut violations)?;

    let metadata = load_target_metadata(&host_triple)?;
    if !approved_allocator_graph(&metadata) {
        violations.push("expected only crates.io mimalloc 0.1.52 -> libmimalloc-sys 0.1.49; review allocator source, versions and incoming edges".to_owned());
    }
    if !root_forbids_unsafe {
        violations.push(
            "root Cargo.toml must set `[workspace.lints.rust] unsafe_code = \"forbid\"`".to_owned(),
        );
    }

    let packages_by_id: HashMap<&str, &MetadataPackage> = metadata
        .packages
        .iter()
        .map(|pkg| (pkg.id.as_str(), pkg))
        .collect();
    let packages_by_name_ver: HashMap<(&str, &str), &MetadataPackage> = metadata
        .packages
        .iter()
        .map(|pkg| ((pkg.name.as_str(), pkg.version.as_str()), pkg))
        .collect();
    let workspace_set: HashSet<&str> = metadata
        .workspace_members
        .iter()
        .map(String::as_str)
        .collect();

    for member_id in &metadata.workspace_members {
        let Some(pkg) = packages_by_id.get(member_id.as_str()) else {
            violations.push(format!(
                "workspace member `{member_id}` missing from cargo metadata packages"
            ));
            continue;
        };
        check_workspace_member(pkg, root_forbids_unsafe, &mut violations)?;
    }

    let allowed_licenses: HashSet<String> = deny_cfg.licenses.allow.into_iter().collect();
    let (always_banned_crates, prod_banned_crates) = partition_banned_crates(&deny_cfg.bans.deny);

    // 1. Verify `nozdormu-dns*` production edges (`normal` + `build`) contain zero third-party
    //    DNS crates (`hickory-*`, `trust-dns-*`), GeoIP C crates, or disallowed crypto.
    let dns_prod_pkg_keys = collect_dns_prod_tree_packages(&host_triple)?;
    if dns_prod_pkg_keys.is_empty() {
        violations.push(
            "cargo tree (nozdormu-dns* normal,build) returned zero production packages".to_owned(),
        );
    }
    for (name, version) in &dns_prod_pkg_keys {
        match packages_by_name_ver.get(&(name.as_str(), version.as_str())) {
            Some(pkg) => check_production_package(pkg, &prod_banned_crates, &mut violations),
            None => violations.push(format!(
                "DNS production package `{name}` v{version} missing from cargo metadata packages"
            )),
        }
    }

    // 2. Verify all active edges (including `dev`) against git source allowlist, SPDX license
    //    allowlist (plus explicit first-party `license-file` exemptions), bans, and `-sys` rules.
    let active_pkg_keys = collect_tree_packages(&host_triple, "normal,build,dev")?;
    if active_pkg_keys.is_empty() {
        violations.push("cargo tree returned zero active target packages".to_owned());
    }
    for (name, version) in &active_pkg_keys {
        match packages_by_name_ver.get(&(name.as_str(), version.as_str())) {
            Some(pkg) => check_active_package(
                pkg,
                workspace_set.contains(pkg.id.as_str()),
                &always_banned_crates,
                &allowed_licenses,
                &allow_git,
                &mut violations,
            ),
            None => violations.push(format!(
                "activated package `{name}` v{version} missing from cargo metadata packages"
            )),
        }
    }

    if violations.is_empty() {
        report(format_args!(
            "policy: verified {} workspace crate(s), {} DNS production package(s), and {} active target package(s)",
            metadata.workspace_members.len(),
            dns_prod_pkg_keys.len(),
            active_pkg_keys.len()
        ));
        Ok(())
    } else {
        Err(TaskError::PolicyViolation(violations))
    }
}

fn check_proprietary_license_files(
    root: &Path,
    violations: &mut Vec<String>,
) -> Result<(), TaskError> {
    let license_path = root.join("LICENSE");
    match fs::read_to_string(&license_path) {
        Ok(content) => {
            if !content.contains("All Rights Reserved") {
                violations.push(
                    "root LICENSE must contain proprietary \"All Rights Reserved\" notice"
                        .to_owned(),
                );
            }
            if content.contains("MIT License") {
                violations.push("root LICENSE must not contain \"MIT License\"".to_owned());
            }
        }
        Err(_) => {
            violations.push(format!(
                "missing root proprietary LICENSE file at {}",
                license_path.display()
            ));
        }
    }

    let root_manifest_path = root.join("Cargo.toml");
    let raw = fs::read_to_string(&root_manifest_path).map_err(|source| TaskError::Io {
        path: root_manifest_path.clone(),
        source,
    })?;
    let parsed: RootManifest = toml::from_str(&raw).map_err(|source| TaskError::Toml {
        path: root_manifest_path,
        source,
    })?;
    let pkg = parsed.workspace.and_then(|ws| ws.package);
    let license_file = pkg.as_ref().and_then(|p| p.license_file.as_deref());
    let spdx_license = pkg.as_ref().and_then(|p| p.license.as_deref());
    if license_file != Some("LICENSE") {
        violations.push(
            "root Cargo.toml [workspace.package] must set `license-file = \"LICENSE\"`".to_owned(),
        );
    }
    if let Some(lic) = spdx_license {
        violations.push(format!(
            "root Cargo.toml [workspace.package] must not set open-source SPDX `license = \"{lic}\"`"
        ));
    }
    Ok(())
}

fn check_no_external_path_deps(root: &Path, violations: &mut Vec<String>) -> Result<(), TaskError> {
    let mut manifests = vec![root.join("Cargo.toml"), root.join("fuzz/Cargo.toml")];
    let crates_dir = root.join("crates");
    if let Ok(entries) = fs::read_dir(&crates_dir) {
        for entry in entries.flatten() {
            let candidate = entry.path().join("Cargo.toml");
            if candidate.is_file() {
                manifests.push(candidate);
            }
        }
    }
    manifests.sort();

    for manifest_path in manifests {
        if !manifest_path.is_file() {
            continue;
        }
        let raw = fs::read_to_string(&manifest_path).map_err(|source| TaskError::Io {
            path: manifest_path.clone(),
            source,
        })?;
        let val: toml::Value = toml::from_str(&raw).map_err(|source| TaskError::Toml {
            path: manifest_path.clone(),
            source,
        })?;
        let mut found = Vec::new();
        collect_path_dep_values(&val, &mut found);
        for dep_path in found {
            if escapes_repo_root(root, &manifest_path, &dep_path) {
                let rel_manifest = manifest_path.strip_prefix(root).unwrap_or(&manifest_path);
                violations.push(format!(
                    "manifest `{}` has external relative path dependency `{dep_path}`",
                    rel_manifest.display()
                ));
            }
        }
    }
    Ok(())
}

fn collect_path_dep_values(val: &toml::Value, out: &mut Vec<String>) {
    match val {
        toml::Value::Table(tbl) => {
            if let Some(toml::Value::String(p)) = tbl.get("path") {
                out.push(p.clone());
            }
            for (k, v) in tbl {
                if k == "dependencies"
                    || k == "dev-dependencies"
                    || k == "build-dependencies"
                    || k == "workspace"
                    || k == "target"
                    || k == "patch"
                    || matches!(v, toml::Value::Table(_))
                {
                    collect_path_dep_values(v, out);
                }
            }
        }
        toml::Value::Array(arr) => {
            for item in arr {
                collect_path_dep_values(item, out);
            }
        }
        _ => {}
    }
}

fn escapes_repo_root(root: &Path, manifest_path: &Path, rel_path: &str) -> bool {
    let Some(base_dir) = manifest_path.parent() else {
        return true;
    };
    let candidate = normalize_lexical(&base_dir.join(rel_path));
    let norm_root = normalize_lexical(root);
    !candidate.starts_with(&norm_root)
}

fn normalize_lexical(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            std::path::Component::CurDir => {}
            std::path::Component::ParentDir => {
                let _ = out.pop();
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

fn partition_banned_crates(deny_entries: &[DenyBanEntry]) -> (HashSet<String>, HashSet<String>) {
    let prod_only_set: HashSet<&str> = PROD_ONLY_BANNED_CRATES.iter().copied().collect();
    let mut always_banned: HashSet<String> = ALWAYS_BANNED_CRATES
        .iter()
        .map(|s| (*s).to_owned())
        .collect();
    let mut prod_banned = always_banned.clone();
    for &crate_name in PROD_ONLY_BANNED_CRATES {
        prod_banned.insert(crate_name.to_owned());
    }
    for entry in deny_entries {
        prod_banned.insert(entry.crate_name.clone());
        if !prod_only_set.contains(entry.crate_name.as_str()) {
            always_banned.insert(entry.crate_name.clone());
        }
    }
    (always_banned, prod_banned)
}

fn collect_dns_prod_tree_packages(
    host_triple: &str,
) -> Result<BTreeSet<(String, String)>, TaskError> {
    let mut args = vec![
        "tree".to_owned(),
        "--locked".to_owned(),
        "--target".to_owned(),
        host_triple.to_owned(),
        "--edges".to_owned(),
        "normal,build".to_owned(),
        "--prefix".to_owned(),
        "none".to_owned(),
        "--format".to_owned(),
        "{p}".to_owned(),
    ];
    for crate_name in DNS_WORKSPACE_CRATES {
        args.push("-p".to_owned());
        args.push((*crate_name).to_owned());
    }
    let tree_out = Step::cargo(args).output_stdout()?;
    Ok(parse_cargo_tree_packages(&tree_out))
}

fn collect_tree_packages(
    host_triple: &str,
    edges: &str,
) -> Result<BTreeSet<(String, String)>, TaskError> {
    let tree_out = Step::cargo([
        "tree",
        "--locked",
        "--all-features",
        "--target",
        host_triple,
        "--edges",
        edges,
        "--prefix",
        "none",
        "--format",
        "{p}",
    ])
    .output_stdout()?;
    Ok(parse_cargo_tree_packages(&tree_out))
}

/// Parses `(name, version)` pairs from `cargo tree --prefix none --format {p}` output.
pub(crate) fn parse_cargo_tree_packages(tree_output: &str) -> BTreeSet<(String, String)> {
    let mut packages = BTreeSet::new();
    for line in tree_output.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let mut parts = trimmed.split_whitespace();
        let Some(name) = parts.next() else {
            continue;
        };
        let Some(raw_ver) = parts.next() else {
            continue;
        };
        let version = raw_ver.strip_prefix('v').unwrap_or(raw_ver);
        packages.insert((name.to_owned(), version.to_owned()));
    }
    packages
}

fn load_target_metadata(host_triple: &str) -> Result<CargoMetadata, TaskError> {
    let metadata_json = Step::cargo([
        "metadata",
        "--locked",
        "--format-version",
        "1",
        "--all-features",
        "--filter-platform",
        host_triple,
    ])
    .output_stdout()?;

    serde_json::from_str(&metadata_json).map_err(|source| TaskError::Json {
        context: "cargo metadata",
        source,
    })
}

fn detect_host_triple() -> Result<String, TaskError> {
    let out = Step::new("rustc", ["-vV"]).output_stdout()?;
    for line in out.lines() {
        if let Some(rest) = line.strip_prefix("host:") {
            let triple = rest.trim();
            if !triple.is_empty() {
                return Ok(triple.to_owned());
            }
        }
    }
    Err(TaskError::HostTriple(
        "`host:` line not found in `rustc -vV`".to_owned(),
    ))
}

fn load_deny_config(path: &Path) -> Result<DenyConfig, TaskError> {
    let content = fs::read_to_string(path).map_err(|source| TaskError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    toml::from_str(&content).map_err(|source| TaskError::Toml {
        path: path.to_path_buf(),
        source,
    })
}

fn check_root_unsafe_forbid(path: &Path) -> Result<bool, TaskError> {
    let content = fs::read_to_string(path).map_err(|source| TaskError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    let manifest: RootManifest = toml::from_str(&content).map_err(|source| TaskError::Toml {
        path: path.to_path_buf(),
        source,
    })?;
    let forbids = manifest
        .workspace
        .and_then(|ws| ws.lints)
        .and_then(|lints| lints.rust)
        .is_some_and(|rust| is_unsafe_forbid(&rust));
    Ok(forbids)
}

fn is_unsafe_forbid(rust_lints: &HashMap<String, toml::Value>) -> bool {
    match rust_lints.get("unsafe_code") {
        Some(toml::Value::String(s)) => s == "forbid",
        Some(toml::Value::Table(tbl)) => {
            tbl.get("level").and_then(toml::Value::as_str) == Some("forbid")
        }
        _ => false,
    }
}

fn check_workspace_member(
    pkg: &MetadataPackage,
    root_forbids_unsafe: bool,
    violations: &mut Vec<String>,
) -> Result<(), TaskError> {
    if pkg.publish.as_deref() != Some(&[]) {
        violations.push(format!(
            "workspace crate `{}` must set `publish = false`",
            pkg.name
        ));
    }
    if let Some(lic) = pkg.license.as_deref() {
        violations.push(format!(
            "workspace crate `{}` must use proprietary `license-file` (found SPDX `license = \"{lic}\"`)",
            pkg.name
        ));
    }
    if pkg.edition != "2024" {
        violations.push(format!(
            "workspace crate `{}` must use edition = \"2024\" (found `{}`)",
            pkg.name, pkg.edition
        ));
    }
    if pkg.rust_version.as_deref() != Some("1.99.0") {
        violations.push(format!(
            "workspace crate `{}` must set rust-version = \"1.99.0\" (found `{:?}`)",
            pkg.name, pkg.rust_version
        ));
    }

    let manifest_raw = fs::read_to_string(&pkg.manifest_path).map_err(|source| TaskError::Io {
        path: pkg.manifest_path.clone(),
        source,
    })?;
    let member_manifest: MemberManifest =
        toml::from_str(&manifest_raw).map_err(|source| TaskError::Toml {
            path: pkg.manifest_path.clone(),
            source,
        })?;
    let inherits_root = member_manifest
        .lints
        .as_ref()
        .and_then(|l| l.workspace)
        .unwrap_or(false)
        && root_forbids_unsafe;
    let sets_forbid = member_manifest
        .lints
        .as_ref()
        .and_then(|l| l.rust.as_ref())
        .is_some_and(is_unsafe_forbid);

    if !inherits_root && !sets_forbid {
        violations.push(format!(
            "workspace crate `{}` must inherit `[lints] workspace = true` or set `unsafe_code = \"forbid\"`",
            pkg.name
        ));
    }
    Ok(())
}

fn check_production_package(
    pkg: &MetadataPackage,
    prod_banned_crates: &HashSet<String>,
    violations: &mut Vec<String>,
) {
    if prod_banned_crates.contains(&pkg.name) {
        violations.push(format!(
            "banned crate `{}` v{} found in DNS production (normal+build) dependency graph",
            pkg.name, pkg.version
        ));
    }
    if (pkg.name.ends_with("-sys") || pkg.name.ends_with("_sys"))
        && !ALLOWED_SYS_CRATES.contains(&pkg.name.as_str())
        && !approved_allocator_sys(pkg)
    {
        violations.push(format!(
            "disallowed native `-sys` crate `{}` v{} found in DNS production dependency graph",
            pkg.name, pkg.version
        ));
    }
    if pkg.name == "protoc" || pkg.name.starts_with("protoc-") {
        violations.push(format!(
            "disallowed protoc crate `{}` v{} found in DNS production dependency graph",
            pkg.name, pkg.version
        ));
    }
}

fn approved_allocator_sys(pkg: &MetadataPackage) -> bool {
    pkg.name == "libmimalloc-sys"
        && pkg.version == "0.1.49"
        && pkg.source.as_deref() == Some(CRATES_IO)
}

fn approved_allocator_graph(metadata: &CargoMetadata) -> bool {
    let mut wrappers = metadata.packages.iter().filter(|p| p.name == "mimalloc");
    let mut bindings = metadata
        .packages
        .iter()
        .filter(|p| p.name == "libmimalloc-sys");
    let (Some(wrapper), Some(sys), Some(graph)) =
        (wrappers.next(), bindings.next(), &metadata.resolve)
    else {
        return false;
    };
    wrapper.version == "0.1.52"
        && wrapper.source.as_deref() == Some(CRATES_IO)
        && approved_allocator_sys(sys)
        && wrappers.next().is_none()
        && bindings.next().is_none()
        && graph
            .nodes
            .iter()
            .filter(|n| n.dependencies.contains(&sys.id))
            .map(|n| &n.id)
            .eq([&wrapper.id])
}

fn is_allowed_git_source(source: &str, allow_git: &[String]) -> bool {
    let Some(rest) = source.strip_prefix("git+") else {
        return false;
    };
    let repo_url = rest.split(['?', '#']).next().unwrap_or(rest);
    allow_git.iter().any(|allowed| allowed == repo_url)
}

fn is_first_party_license_file_exempt(pkg: &MetadataPackage) -> bool {
    let Some(source) = pkg.source.as_deref() else {
        return false;
    };
    if pkg.name == "zilliax" {
        return source.starts_with("git+ssh://git@github.com/NozdormuCDN/zilliax.git?rev=");
    }
    if ZEPHRYS_CRATES.contains(&pkg.name.as_str()) {
        return source.starts_with(ZEPHRYS_GIT_PREFIX);
    }
    if FIRST_PARTY_MITNC_CRATES.contains(&pkg.name.as_str()) {
        return source == CRATES_IO || source.starts_with(DREDGE_GIT_PREFIX);
    }
    false
}

fn check_active_package(
    pkg: &MetadataPackage,
    is_workspace_member: bool,
    banned_crates: &HashSet<String>,
    allowed_licenses: &HashSet<String>,
    allow_git: &[String],
    violations: &mut Vec<String>,
) {
    if banned_crates.contains(&pkg.name) {
        violations.push(format!(
            "banned crate `{}` v{} found in active dependency graph",
            pkg.name, pkg.version
        ));
    }
    if (pkg.name.ends_with("-sys") || pkg.name.ends_with("_sys"))
        && !ALLOWED_SYS_CRATES.contains(&pkg.name.as_str())
        && !approved_allocator_sys(pkg)
    {
        violations.push(format!(
            "disallowed native `-sys` crate `{}` v{} found in active dependency graph",
            pkg.name, pkg.version
        ));
    }
    if pkg.name == "protoc" || pkg.name.starts_with("protoc-") {
        violations.push(format!(
            "disallowed protoc crate `{}` v{} found in active dependency graph",
            pkg.name, pkg.version
        ));
    }

    if !is_workspace_member {
        if let Some(source) = pkg.source.as_deref()
            && source.starts_with("git+")
            && !is_allowed_git_source(source, allow_git)
        {
            violations.push(format!(
                "crate `{}` v{} comes from disallowed git source `{source}`",
                pkg.name, pkg.version
            ));
        }

        match pkg.license.as_deref() {
            Some(expr) if is_spdx_allowed(expr, allowed_licenses) => {}
            Some(expr) => {
                violations.push(format!(
                    "crate `{}` v{} has disallowed license expression `{expr}`",
                    pkg.name, pkg.version
                ));
            }
            None if is_first_party_license_file_exempt(pkg) => {}
            None => {
                violations.push(format!(
                    "crate `{}` v{} has no SPDX license metadata",
                    pkg.name, pkg.version
                ));
            }
        }
    }
}

/// Evaluates an SPDX license expression (`OR`, `AND`, `/`, parentheses, `WITH`) against `allowed`.
pub(crate) fn is_spdx_allowed(expr: &str, allowed: &HashSet<String>) -> bool {
    let tokens = tokenize_spdx(expr);
    if tokens.is_empty() {
        return false;
    }
    let mut pos = 0usize;
    let ok = parse_or(&tokens, &mut pos, allowed);
    ok && pos == tokens.len()
}

#[derive(Debug, PartialEq, Eq)]
enum SpdxTok {
    LParen,
    RParen,
    Or,
    And,
    Atom(String),
}

fn tokenize_spdx(expr: &str) -> Vec<SpdxTok> {
    let mut raw = Vec::new();
    let mut cur = String::new();
    for ch in expr.chars() {
        match ch {
            '(' | ')' | '/' => {
                if !cur.is_empty() {
                    raw.push(std::mem::take(&mut cur));
                }
                raw.push(ch.to_string());
            }
            c if c.is_whitespace() => {
                if !cur.is_empty() {
                    raw.push(std::mem::take(&mut cur));
                }
            }
            _ => cur.push(ch),
        }
    }
    if !cur.is_empty() {
        raw.push(cur);
    }

    let mut out = Vec::new();
    let mut idx = 0usize;
    while idx < raw.len() {
        match raw[idx].as_str() {
            "(" => out.push(SpdxTok::LParen),
            ")" => out.push(SpdxTok::RParen),
            "/" | "OR" => out.push(SpdxTok::Or),
            "AND" => out.push(SpdxTok::And),
            atom => {
                if idx + 2 < raw.len() && raw[idx + 1] == "WITH" {
                    out.push(SpdxTok::Atom(format!("{atom} WITH {}", raw[idx + 2])));
                    idx += 2;
                } else {
                    out.push(SpdxTok::Atom(atom.to_owned()));
                }
            }
        }
        idx += 1;
    }
    out
}

fn parse_or(tokens: &[SpdxTok], pos: &mut usize, allowed: &HashSet<String>) -> bool {
    let mut result = parse_and(tokens, pos, allowed);
    while *pos < tokens.len() && tokens[*pos] == SpdxTok::Or {
        *pos += 1;
        let rhs = parse_and(tokens, pos, allowed);
        result = result || rhs;
    }
    result
}

fn parse_and(tokens: &[SpdxTok], pos: &mut usize, allowed: &HashSet<String>) -> bool {
    let mut result = parse_atom(tokens, pos, allowed);
    while *pos < tokens.len() && tokens[*pos] == SpdxTok::And {
        *pos += 1;
        let rhs = parse_atom(tokens, pos, allowed);
        result = result && rhs;
    }
    result
}

fn parse_atom(tokens: &[SpdxTok], pos: &mut usize, allowed: &HashSet<String>) -> bool {
    if *pos >= tokens.len() {
        return false;
    }
    match &tokens[*pos] {
        SpdxTok::LParen => {
            *pos += 1;
            let inner = parse_or(tokens, pos, allowed);
            if *pos < tokens.len() && tokens[*pos] == SpdxTok::RParen {
                *pos += 1;
                inner
            } else {
                false
            }
        }
        SpdxTok::Atom(id) => {
            *pos += 1;
            allowed.contains(id)
        }
        SpdxTok::RParen | SpdxTok::Or | SpdxTok::And => false,
    }
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeSet, HashSet};
    use std::path::{Path, PathBuf};

    use super::{
        ALWAYS_BANNED_CRATES, CRATES_IO, MetadataPackage, PROD_ONLY_BANNED_CRATES,
        check_active_package, check_production_package, escapes_repo_root, is_allowed_git_source,
        is_first_party_license_file_exempt, is_spdx_allowed, parse_cargo_tree_packages,
    };

    #[test]
    fn allocator_requires_exact_registry_pair_and_sole_parent() {
        use super::{CargoMetadata, MetadataNode, MetadataResolve, approved_allocator_graph};
        let package = |name: &str, version: &str| MetadataPackage {
            id: format!("{name}@{version}"),
            name: name.to_owned(),
            version: version.to_owned(),
            source: Some(CRATES_IO.to_owned()),
            edition: "2024".to_owned(),
            rust_version: None,
            license: Some("MIT".to_owned()),
            publish: None,
            manifest_path: "Cargo.toml".into(),
        };
        let wrapper = package("mimalloc", "0.1.52");
        let sys = package("libmimalloc-sys", "0.1.49");
        let parent = || MetadataNode {
            id: "mimalloc@0.1.52".to_owned(),
            dependencies: vec!["libmimalloc-sys@0.1.49".to_owned()],
        };
        let mut metadata = CargoMetadata {
            packages: vec![wrapper, sys],
            workspace_members: vec![],
            resolve: Some(MetadataResolve {
                nodes: vec![parent()],
            }),
        };
        assert!(approved_allocator_graph(&metadata));
        for i in 0..2 {
            let original =
                std::mem::replace(&mut metadata.packages[i].version, "0.1.53".to_owned());
            assert!(!approved_allocator_graph(&metadata));
            metadata.packages[i].version = original;
            for source in [
                None,
                Some("git+https://example.invalid".to_owned()),
                Some("registry+https://example.invalid/index".to_owned()),
            ] {
                metadata.packages[i].source = source;
                assert!(!approved_allocator_graph(&metadata));
            }
            metadata.packages[i].source = Some(CRATES_IO.to_owned());
        }
        metadata.resolve = Some(MetadataResolve {
            nodes: vec![
                parent(),
                MetadataNode {
                    id: "direct".to_owned(),
                    ..parent()
                },
            ],
        });
        assert!(!approved_allocator_graph(&metadata));
        metadata.resolve = Some(MetadataResolve { nodes: vec![] });
        assert!(!approved_allocator_graph(&metadata));
        metadata.resolve = Some(MetadataResolve {
            nodes: vec![parent()],
        });
        for (name, version) in [("mimalloc", "0.1.52"), ("libmimalloc-sys", "0.1.49")] {
            metadata.packages.push(package(name, version));
            assert!(!approved_allocator_graph(&metadata));
            metadata.packages.pop();
        }
        for name in ["other-sys", "other_sys", "libmimalloc-sys"] {
            let mut violations = Vec::new();
            check_active_package(
                &package(name, "0.1.50"),
                false,
                &HashSet::new(),
                &allowed(),
                &[],
                &mut violations,
            );
            assert_eq!(violations.len(), 1);
        }
    }

    fn allowed() -> HashSet<String> {
        [
            "MIT",
            "Apache-2.0",
            "Apache-2.0 WITH LLVM-exception",
            "BSD-3-Clause",
            "Unicode-3.0",
        ]
        .into_iter()
        .map(str::to_owned)
        .collect()
    }

    #[test]
    fn spdx_expressions_evaluate_correctly() {
        let set = allowed();
        assert!(is_spdx_allowed("MIT", &set));
        assert!(is_spdx_allowed("MIT OR Apache-2.0", &set));
        assert!(is_spdx_allowed("MIT OR GPL-3.0-only", &set));
        assert!(is_spdx_allowed("MIT/Apache-2.0", &set));
        assert!(is_spdx_allowed("(MIT OR Apache-2.0) AND Unicode-3.0", &set));
        assert!(is_spdx_allowed("Apache-2.0 WITH LLVM-exception", &set));
        assert!(!is_spdx_allowed("GPL-3.0-only", &set));
        assert!(!is_spdx_allowed("MIT AND GPL-3.0-only", &set));
        assert!(!is_spdx_allowed("", &set));
    }

    #[test]
    fn parses_cargo_tree_package_lines() {
        let sample = "\nnozdormu-dns-wire v0.1.1 (/tmp/ws/crates/nozdormu-dns-wire)\naws-lc-rs v1.20.0\naws-lc-sys v0.48.0 (*)\nzeroize_derive v1.5.0 (proc-macro)\nzeroize_derive v1.5.0 (proc-macro) (*)\n";
        let parsed = parse_cargo_tree_packages(sample);
        let expected = BTreeSet::from([
            ("aws-lc-rs".to_owned(), "1.20.0".to_owned()),
            ("aws-lc-sys".to_owned(), "0.48.0".to_owned()),
            ("nozdormu-dns-wire".to_owned(), "0.1.1".to_owned()),
            ("zeroize_derive".to_owned(), "1.5.0".to_owned()),
        ]);
        assert_eq!(parsed, expected);
    }

    #[test]
    fn git_source_and_first_party_license_file_rules_work() {
        let allow_git = vec!["ssh://git@github.com/NozdormuCDN/zephrys.git".to_owned()];
        assert!(is_allowed_git_source(
            "git+ssh://git@github.com/NozdormuCDN/zephrys.git?branch=main#cdb6d75",
            &allow_git
        ));
        assert!(!is_allowed_git_source(
            "git+https://github.com/attacker/zephrys.git?branch=main#deadbeef",
            &allow_git
        ));

        let make_pkg = |name: &str, source: &str| MetadataPackage {
            id: format!("{name}@0.3.1"),
            name: name.to_owned(),
            version: "0.3.1".to_owned(),
            source: Some(source.to_owned()),
            edition: "2024".to_owned(),
            rust_version: None,
            license: None,
            publish: None,
            manifest_path: PathBuf::from("Cargo.toml"),
        };
        let source = "git+ssh://git@github.com/NozdormuCDN/zilliax.git?rev=a78aee9#abc";
        assert!(is_first_party_license_file_exempt(&make_pkg(
            "zilliax", source
        )));
        assert!(!is_first_party_license_file_exempt(&make_pkg(
            "zilliax", CRATES_IO
        )));
        assert!(!is_first_party_license_file_exempt(&make_pkg(
            "zilliax",
            "git+ssh://git@github.com/NozdormuCDN/zilliax.git.evil?rev=test"
        )));
        assert!(is_first_party_license_file_exempt(&make_pkg(
            "zephrys",
            "git+ssh://git@github.com/NozdormuCDN/zephrys.git?branch=main#cdb6d75"
        )));
        assert!(!is_first_party_license_file_exempt(&make_pkg(
            "zephrys", CRATES_IO
        )));
        assert!(is_first_party_license_file_exempt(&make_pkg(
            "dredge-ng",
            CRATES_IO
        )));
        assert!(is_first_party_license_file_exempt(&make_pkg(
            "lers-acme",
            CRATES_IO
        )));
        assert!(is_first_party_license_file_exempt(&make_pkg(
            "windlord", CRATES_IO
        )));
        assert!(!is_first_party_license_file_exempt(&make_pkg(
            "unknown-crate",
            CRATES_IO
        )));
    }

    #[test]
    fn rejects_external_relative_paths_only() {
        let root = Path::new("/ws/nozdormu");
        assert!(!escapes_repo_root(
            root,
            &root.join("Cargo.toml"),
            "crates/nozdormu-proto"
        ));
        assert!(!escapes_repo_root(
            root,
            &root.join("fuzz/Cargo.toml"),
            "../crates/nozdormu-proto"
        ));
        assert!(escapes_repo_root(
            root,
            &root.join("Cargo.toml"),
            "../lers/crates/lers-core"
        ));
        assert!(escapes_repo_root(
            root,
            &root.join("fuzz/Cargo.toml"),
            "../../nozdormu-ctrl/crates/nozdormu-proto"
        ));
    }

    #[test]
    fn rejects_banned_geoip_dns_and_disallowed_sys_packages() {
        let always_banned: HashSet<String> = ALWAYS_BANNED_CRATES
            .iter()
            .map(|s| (*s).to_owned())
            .collect();
        let mut prod_banned = always_banned.clone();
        for &name in PROD_ONLY_BANNED_CRATES {
            prod_banned.insert(name.to_owned());
        }
        let licenses = allowed();
        let make_pkg = |name: &str| MetadataPackage {
            id: format!("{name}@1.0.0"),
            name: name.to_owned(),
            version: "1.0.0".to_owned(),
            source: None,
            edition: "2024".to_owned(),
            rust_version: Some("1.99.0".to_owned()),
            license: Some("MIT".to_owned()),
            publish: None,
            manifest_path: PathBuf::from("Cargo.toml"),
        };

        let mut all_edge_violations = Vec::new();
        for forbidden in [
            "ring",
            "openssl",
            "pq-sys",
            "sqlite3-sys",
            "libmaxminddb",
            "maxminddb",
            "libz-sys",
        ] {
            check_active_package(
                &make_pkg(forbidden),
                false,
                &always_banned,
                &licenses,
                &[],
                &mut all_edge_violations,
            );
            assert!(
                all_edge_violations.iter().any(|v| v.contains(forbidden)),
                "expected all-edge violation for {forbidden}"
            );
        }

        let mut prod_violations = Vec::new();
        for prod_forbidden in [
            "hickory-proto",
            "hickory-server",
            "hickory-resolver",
            "hickory-client",
            "trust-dns-proto",
            "trust-dns-server",
            "libmaxminddb",
            "maxminddb",
            "ring",
            "libz-sys",
        ] {
            check_production_package(
                &make_pkg(prod_forbidden),
                &prod_banned,
                &mut prod_violations,
            );
            assert!(
                prod_violations.iter().any(|v| v.contains(prod_forbidden)),
                "expected production violation for {prod_forbidden}"
            );
        }
        check_production_package(&make_pkg("aws-lc-sys"), &prod_banned, &mut prod_violations);
        check_production_package(
            &make_pkg("linux-raw-sys"),
            &prod_banned,
            &mut prod_violations,
        );
        assert!(!prod_violations.iter().any(|v| v.contains("aws-lc-sys")));
        assert!(!prod_violations.iter().any(|v| v.contains("linux-raw-sys")));
    }
}
