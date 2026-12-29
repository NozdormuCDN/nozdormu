//! Declarative TOML/YAML gateway file schema and atomic IR compilation/validation.

use std::collections::HashSet;
use std::fs;
use std::net::IpAddr;
use std::path::{Path, PathBuf};

use nozdormu_gateway_ir::{
    AutoTlsSpec, GatewayEndpointSpec, GatewaySnapshot, GlobalFeatureGates, L4RouteSpec,
    L7RouteSpec, ListenerId, ListenerProtocol, ListenerSpec, RouteFeaturePolicy, RouteId,
    RouteMatch, ShieldRingSpec, UpstreamPoolSpec, WeightedBackendRef,
};
use nozdormu_proto::{
    CertId, CertSource, EdgeCertificateBundle, SecretText, SiteId, TenantId, UpstreamPoolId,
    WafProfileConfig, WafProfileId,
};
use serde::{Deserialize, Serialize};

use crate::error::FileProviderError;
use zilliax::gateway::{Gateway, Issuer};

/// Top-level declarative TOML/YAML gateway configuration for `--mode file-watch`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GatewayFileConfig {
    /// Global 3-tier feature toggles (defaults to [`GlobalFeatureGates::on_demand`] for pure
    /// gateway zero-overhead startup).
    #[serde(default = "GlobalFeatureGates::on_demand")]
    pub features: GlobalFeatureGates,
    /// Active L4/L7 listeners.
    #[serde(default)]
    pub listeners: Vec<ListenerSpec>,
    /// Upstream backend pools.
    #[serde(default)]
    pub upstreams: Vec<UpstreamPoolSpec>,
    /// L7 HTTP/gRPC route definitions.
    #[serde(default)]
    pub http_routes: Vec<L7RouteSpec>,
    /// L4 TCP/TLS SNI passthrough/UDP route definitions.
    #[serde(default)]
    pub l4_routes: Vec<L4RouteSpec>,
    /// Static TLS certificates (inline PEM or file paths).
    #[serde(default)]
    pub certificates: Vec<FileCertEntry>,
    /// Shared WAF profile bundles (inline text or file paths).
    #[serde(default)]
    pub waf_profiles: Vec<FileWafProfileEntry>,
    /// Optional Origin Shield ring configuration.
    #[serde(default)]
    pub shield_ring: Option<ShieldRingSpec>,
    /// Optional embedded `lers-core` Auto-TLS configuration.
    #[serde(default)]
    pub auto_tls: Option<AutoTlsSpec>,
}

impl Default for GatewayFileConfig {
    fn default() -> Self {
        Self {
            features: GlobalFeatureGates::on_demand(),
            listeners: Vec::new(),
            upstreams: Vec::new(),
            http_routes: Vec::new(),
            l4_routes: Vec::new(),
            certificates: Vec::new(),
            waf_profiles: Vec::new(),
            shield_ring: None,
            auto_tls: None,
        }
    }
}

/// Static certificate entry supporting inline PEM or filesystem paths.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileCertEntry {
    /// Logical certificate ID.
    pub id: String,
    /// Optional tenant/namespace owner.
    #[serde(default)]
    pub tenant_id: Option<String>,
    /// Subject hostnames, wildcards, or IP addresses.
    pub subjects: Vec<String>,
    /// Inline certificate chain PEM.
    #[serde(default)]
    pub chain_pem: Option<String>,
    /// Path to certificate chain PEM file.
    #[serde(default)]
    pub cert_path: Option<PathBuf>,
    /// Inline private key PEM.
    #[serde(default)]
    pub key_pem: Option<String>,
    /// Path to private key PEM file.
    #[serde(default)]
    pub key_path: Option<PathBuf>,
}

/// Shared WAF profile entry supporting inline directives or a rules file path.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileWafProfileEntry {
    /// Unique profile identifier.
    pub id: String,
    /// Optional inline ModSecurity/Coraza/Zephrys directives bundle.
    #[serde(default)]
    pub rules_text: Option<String>,
    /// Optional file path containing directives.
    #[serde(default)]
    pub rules_path: Option<PathBuf>,
}

impl GatewayFileConfig {
    /// Parses a single `.toml`, `.yaml`, or `.yml` file.
    ///
    /// # Errors
    ///
    /// Returns [`FileProviderError`] on I/O, extension, or syntax errors.
    pub fn parse_file(path: &Path) -> Result<Self, FileProviderError> {
        let content = fs::read_to_string(path).map_err(|source| FileProviderError::Io {
            path: path.to_path_buf(),
            source,
        })?;
        Self::parse_str(path, &content)
    }

    /// Parses configuration text using the extension of `path` to pick TOML vs YAML.
    ///
    /// # Errors
    ///
    /// Returns [`FileProviderError`] on unsupported extension or syntax errors.
    pub fn parse_str(path: &Path, content: &str) -> Result<Self, FileProviderError> {
        let ext = path
            .extension()
            .and_then(|s| s.to_str())
            .map(str::to_ascii_lowercase);
        match ext.as_deref() {
            Some("toml")
                if content
                    .parse::<toml::Table>()
                    .is_ok_and(|table| table.contains_key("reverse_proxy")) =>
            {
                let plan = Gateway::parse(content, "standalone").map_err(|err| {
                    FileProviderError::Validation(format!("{}: {err}", path.display()))
                })?;
                let mut cfg = Self::default();
                let tls = plan
                    .sites()
                    .values()
                    .any(|site| site.issuer != Issuer::Http);
                for (id, protocol, addr) in [
                    ("http", ListenerProtocol::Http, plan.http),
                    ("https", ListenerProtocol::Https, tls.then_some(plan.https)),
                    ("h3", ListenerProtocol::H3, tls.then_some(plan.https)),
                ] {
                    if let Some(addr) = addr {
                        cfg.listeners.push(ListenerSpec {
                            id: ListenerId::new(id),
                            protocol,
                            bind_addr: addr.ip().to_string(),
                            port: addr.port(),
                            ..ListenerSpec::default()
                        });
                    }
                }
                for (host, site) in plan.sites() {
                    let pool_id = UpstreamPoolId::new(host);
                    cfg.upstreams.push(UpstreamPoolSpec {
                        id: pool_id.clone(),
                        endpoints: vec![GatewayEndpointSpec {
                            addr: site.upstream.clone(),
                            weight: 1,
                            tls: false,
                            status: nozdormu_gateway_ir::EndpointStatus::Ready,
                        }],
                        ..UpstreamPoolSpec::default()
                    });
                    let secure = site.issuer != Issuer::Http;
                    cfg.http_routes.push(L7RouteSpec {
                        id: RouteId::new(host),
                        site_id: SiteId::new(host),
                        name: host.clone(),
                        listener_port: if secure {
                            None
                        } else {
                            plan.http.map(|addr| addr.port())
                        },
                        matches: vec![RouteMatch {
                            hostnames: vec![host.clone()],
                            ..RouteMatch::default()
                        }],
                        backends: vec![WeightedBackendRef {
                            pool_id,
                            weight: 1,
                            filters: Vec::new(),
                        }],
                        static_dir: None,
                        module: None,
                        policy: RouteFeaturePolicy {
                            h3_alt_svc: secure,
                            ..RouteFeaturePolicy::default()
                        },
                        ..L7RouteSpec::default()
                    });
                }
                cfg.auto_tls = Some(AutoTlsSpec {
                    enabled: tls,
                    storage_dir: Some(path.with_file_name(".zilliax")),
                    local: Some(std::sync::Arc::new(plan)),
                    ..AutoTlsSpec::default()
                });
                Ok(cfg)
            }
            Some("toml") => toml::from_str(content).map_err(|source| FileProviderError::Toml {
                path: path.to_path_buf(),
                source,
            }),
            Some("yaml" | "yml") => {
                serde_saphyr::from_str(content).map_err(|err| FileProviderError::Yaml {
                    path: path.to_path_buf(),
                    message: err.to_string(),
                })
            }
            _ => Err(FileProviderError::UnsupportedExtension {
                path: path.to_path_buf(),
            }),
        }
    }

    /// Loads either a single file or merges every `.toml`/`.yaml`/`.yml` file in a directory
    /// in deterministic lexicographical filename order.
    ///
    /// # Errors
    ///
    /// Returns [`FileProviderError`] on I/O or parse failure.
    pub fn load_path(path: &Path) -> Result<Self, FileProviderError> {
        if path.is_file() {
            return Self::parse_file(path);
        }
        if !path.is_dir() {
            return Err(FileProviderError::Io {
                path: path.to_path_buf(),
                source: std::io::Error::new(
                    std::io::ErrorKind::NotFound,
                    "gateway config path does not exist",
                ),
            });
        }
        let mut files = collect_config_files(path)?;
        files.sort();
        let mut merged = Self::default();
        let mut features_set = false;
        for file in files {
            let part = Self::parse_file(&file)?;
            if !features_set && part.features != GlobalFeatureGates::on_demand() {
                merged.features = part.features;
                features_set = true;
            }
            merged.listeners.extend(part.listeners);
            merged.upstreams.extend(part.upstreams);
            merged.http_routes.extend(part.http_routes);
            merged.l4_routes.extend(part.l4_routes);
            merged.certificates.extend(part.certificates);
            merged.waf_profiles.extend(part.waf_profiles);
            if part.shield_ring.is_some() {
                merged.shield_ring = part.shield_ring;
            }
            if part.auto_tls.is_some() {
                if merged.auto_tls.is_some() {
                    return Err(FileProviderError::Validation(
                        "more than one automation owner in gateway directory".to_owned(),
                    ));
                }
                merged.auto_tls = part.auto_tls;
            }
        }
        Ok(merged)
    }

    /// Validates all cross-references and loads external PEM/WAF files into a complete immutable
    /// [`GatewaySnapshot`].
    ///
    /// # Errors
    ///
    /// Returns [`FileProviderError`] if any listener, upstream, route, certificate, or WAF file
    /// fails validation or loading.
    #[allow(clippy::too_many_lines)]
    pub fn compile_to_snapshot(
        &self,
        generation: u64,
        revision: u64,
    ) -> Result<GatewaySnapshot, FileProviderError> {
        let mut cert_ids_defined = HashSet::new();
        for cert in &self.certificates {
            if cert.id.trim().is_empty() {
                return Err(FileProviderError::Validation(
                    "certificate `id` must not be empty".to_owned(),
                ));
            }
            if !cert_ids_defined.insert(cert.id.as_str()) {
                return Err(FileProviderError::Validation(format!(
                    "duplicate certificate id `{}`",
                    cert.id
                )));
            }
        }

        let mut scoped_cert_ids = HashSet::new();
        let mut listener_ids = HashSet::new();
        for l in &self.listeners {
            if l.id.as_str().trim().is_empty() {
                return Err(FileProviderError::Validation(
                    "listener `id` must not be empty".to_owned(),
                ));
            }
            if !listener_ids.insert(l.id.as_str()) {
                return Err(FileProviderError::Validation(format!(
                    "duplicate listener id `{}`",
                    l.id.as_str()
                )));
            }
            let _: IpAddr = l.bind_addr.trim().parse().map_err(|err| {
                FileProviderError::Validation(format!(
                    "listener `{}` has invalid bind_addr `{}`: {err}",
                    l.id.as_str(),
                    l.bind_addr
                ))
            })?;
            for cid in &l.cert_ids {
                if !cert_ids_defined.contains(cid.as_str()) {
                    return Err(FileProviderError::Validation(format!(
                        "listener `{}` references unknown certificate `{}`",
                        l.id.as_str(),
                        cid.as_str()
                    )));
                }
                scoped_cert_ids.insert(cid.as_str());
            }
            for alpn in &l.alpn_protocols {
                if alpn.trim().is_empty() {
                    return Err(FileProviderError::Validation(format!(
                        "listener `{}` contains an empty ALPN protocol token",
                        l.id.as_str()
                    )));
                }
            }
        }

        let mut pool_ids = HashSet::new();
        for p in &self.upstreams {
            if p.id.as_str().trim().is_empty() {
                return Err(FileProviderError::Validation(
                    "upstream pool `id` must not be empty".to_owned(),
                ));
            }
            if !pool_ids.insert(p.id.as_str()) {
                return Err(FileProviderError::Validation(format!(
                    "duplicate upstream pool id `{}`",
                    p.id.as_str()
                )));
            }
            if p.endpoints.is_empty() {
                return Err(FileProviderError::Validation(format!(
                    "upstream pool `{}` must have at least one endpoint",
                    p.id.as_str()
                )));
            }
        }

        for r in &self.http_routes {
            let target_count = usize::from(!r.backends.is_empty())
                + usize::from(r.static_dir.is_some())
                + usize::from(r.module.is_some());
            if target_count > 1 {
                return Err(FileProviderError::Validation(format!(
                    "http route `{}` must specify at most one of `backends`, `static_dir`, or `module`",
                    r.id.as_str()
                )));
            }
            if r.module.as_deref().is_some_and(|m| m.trim().is_empty()) {
                return Err(FileProviderError::Validation(format!(
                    "http route `{}` module name must not be empty",
                    r.id.as_str()
                )));
            }
            if let Some(ref sd) = r.static_dir
                && sd.root.as_os_str().is_empty()
            {
                return Err(FileProviderError::Validation(format!(
                    "http route `{}` static_dir.root must not be empty",
                    r.id.as_str()
                )));
            }
            for b in &r.backends {
                if !pool_ids.contains(b.pool_id.as_str()) {
                    return Err(FileProviderError::Validation(format!(
                        "http route `{}` references unknown upstream pool `{}`",
                        r.id.as_str(),
                        b.pool_id.as_str()
                    )));
                }
            }
            if let Some(shield) = &r.policy.origin_shield_pool
                && !pool_ids.contains(shield.as_str())
            {
                return Err(FileProviderError::Validation(format!(
                    "http route `{}` references unknown shield pool `{}`",
                    r.id.as_str(),
                    shield.as_str()
                )));
            }
        }

        for r in &self.l4_routes {
            for b in &r.backends {
                if !pool_ids.contains(b.pool_id.as_str()) {
                    return Err(FileProviderError::Validation(format!(
                        "l4 route `{}` references unknown upstream pool `{}`",
                        r.id.as_str(),
                        b.pool_id.as_str()
                    )));
                }
            }
        }

        let mut global_bindings =
            std::collections::HashMap::<String, zilliax::listener::CertificateSet>::new();
        let mut loaded_keys = std::collections::HashMap::new();
        let mut certificates = Vec::with_capacity(self.certificates.len());
        for cert in &self.certificates {
            let chain_pem = read_inline_or_path(
                cert.chain_pem.as_deref(),
                cert.cert_path.as_deref(),
                &format!("certificate `{}` chain", cert.id),
            )?;
            let key_pem = read_inline_or_path(
                cert.key_pem.as_deref(),
                cert.key_path.as_deref(),
                &format!("certificate `{}` key", cert.id),
            )?;
            let key_pem = SecretText::new(key_pem);
            let invalid = |err: zilliax::Error| {
                FileProviderError::Validation(format!("certificate `{}`: {err}", cert.id))
            };
            let (key, server) = nozdormu_gateway_ir::server_key(
                &chain_pem,
                key_pem.expose_secret(),
                &cert.subjects,
            )
            .map_err(invalid)?;
            let mut subjects = Vec::with_capacity(cert.subjects.len());
            for subject in &cert.subjects {
                let name = if subject == "*" {
                    subject.clone()
                } else {
                    zilliax::normalize_name(subject).map_err(invalid)?
                };
                if !scoped_cert_ids.contains(cert.id.as_str())
                    && global_bindings
                        .entry(name.clone())
                        .or_default()
                        .insert(key.clone())
                        .map_err(invalid)?
                        .is_some()
                {
                    return Err(FileProviderError::Validation(format!(
                        "ambiguous certificate for {name}"
                    )));
                }
                subjects.push(name);
            }
            loaded_keys.insert(cert.id.clone(), (key, subjects.clone()));
            certificates.push(EdgeCertificateBundle {
                delivery: None,
                id: CertId::new(cert.id.clone()),
                tenant_id: TenantId::new(
                    cert.tenant_id
                        .clone()
                        .unwrap_or_else(|| "standalone".to_owned()),
                ),
                subjects,
                chain_pem,
                key_pem,
                not_after_unix: server.info.not_after,
                source: CertSource::Custom,
            });
        }

        // Check subject ambiguity inside each listener that binds explicit `cert_ids`.
        for l in &self.listeners {
            if l.cert_ids.is_empty() {
                continue;
            }
            let mut listener_bindings =
                std::collections::HashMap::<String, zilliax::listener::CertificateSet>::new();
            for cid in &l.cert_ids {
                if let Some((key, subjects)) = loaded_keys.get(cid.as_str()) {
                    for name in subjects {
                        if listener_bindings
                            .entry(name.clone())
                            .or_default()
                            .insert(key.clone())
                            .map_err(|err| {
                                FileProviderError::Validation(format!(
                                    "listener `{}` certificate `{}`: {err}",
                                    l.id.as_str(),
                                    cid.as_str()
                                ))
                            })?
                            .is_some()
                        {
                            return Err(FileProviderError::Validation(format!(
                                "listener `{}` has ambiguous certificate for {name}",
                                l.id.as_str()
                            )));
                        }
                    }
                }
            }
        }

        let mut waf_profiles = Vec::with_capacity(self.waf_profiles.len());
        for prof in &self.waf_profiles {
            let bundle = read_inline_or_path(
                prof.rules_text.as_deref(),
                prof.rules_path.as_deref(),
                &format!("waf profile `{}`", prof.id),
            )?;
            let vfs_path = format!("/{}.conf", prof.id);
            let directives_bundle = vec![(vfs_path, bundle.into_bytes())];
            let mut ctx = aws_lc_rs::digest::Context::new(&aws_lc_rs::digest::SHA256);
            for (path, bytes) in &directives_bundle {
                ctx.update(&(path.len() as u64).to_be_bytes());
                ctx.update(path.as_bytes());
                ctx.update(&(bytes.len() as u64).to_be_bytes());
                ctx.update(bytes);
            }
            let digest = ctx.finish();
            let mut sha = [0u8; 32];
            sha.copy_from_slice(digest.as_ref());
            waf_profiles.push(WafProfileConfig {
                id: WafProfileId::new(prof.id.clone()),
                tenant_id: None,
                content_sha256: sha,
                directives_bundle,
            });
        }

        let mut auto_tls = self.auto_tls.clone();
        if self.features.auto_tls.allows_activation()
            && let Some(spec) = auto_tls
                .as_mut()
                .filter(|cfg| cfg.enabled && cfg.local.is_none())
        {
            let listener = |protocol| {
                self.listeners.iter().find(|l| {
                    l.protocol == protocol && l.tls_mode == nozdormu_gateway_ir::TlsMode::Terminate
                })
            };
            let addr = |listener: &ListenerSpec| {
                listener
                    .bind_addr
                    .parse::<IpAddr>()
                    .ok()
                    .map(|ip| std::net::SocketAddr::new(ip, listener.port))
            };
            let https = listener(ListenerProtocol::Https);
            let hosts = self
                .http_routes
                .iter()
                .filter(|route| {
                    route.listener_port.is_none() || route.listener_port == https.map(|l| l.port)
                })
                .flat_map(|route| &route.matches)
                .flat_map(|rule| &rule.hostnames)
                .filter(|name| {
                    https.is_some_and(|l| {
                        l.hostnames.is_empty()
                            || l.hostnames.iter().any(|pattern| {
                                pattern.eq_ignore_ascii_case(name)
                                    || pattern.strip_prefix("*.").is_some_and(|base| {
                                        name.split_once('.')
                                            .is_some_and(|(_, s)| s.eq_ignore_ascii_case(base))
                                    })
                            })
                    })
                });
            spec.compile_local(
                listener(ListenerProtocol::Http).and_then(addr),
                https.and_then(addr),
                hosts,
                certificates.iter().flat_map(|cert| &cert.subjects),
            )
            .map_err(|err| FileProviderError::Validation(err.to_string()))?;
        }
        let mut snap = GatewaySnapshot {
            https: nozdormu_gateway_ir::HttpsProjection::default(),
            generation,
            revision,
            features: self.features.clone(),
            listeners: self.listeners.clone(),
            http_routes: self.http_routes.clone(),
            l4_routes: self.l4_routes.clone(),
            upstreams: self.upstreams.clone(),
            certificates,
            waf_profiles,
            shield_ring: self.shield_ring.clone(),
            auto_tls,
            purge_watermarks: Vec::new(),
        };
        snap.recompute_all_route_flags();
        Ok(snap)
    }
}

pub(crate) fn collect_config_files(dir: &Path) -> Result<Vec<PathBuf>, FileProviderError> {
    let mut out = Vec::new();
    let entries = fs::read_dir(dir).map_err(|source| FileProviderError::Io {
        path: dir.to_path_buf(),
        source,
    })?;
    for entry in entries {
        let entry = entry.map_err(|source| FileProviderError::Io {
            path: dir.to_path_buf(),
            source,
        })?;
        let path = entry.path();
        if path.is_file()
            && let Some(ext) = path.extension().and_then(|s| s.to_str())
            && matches!(ext.to_ascii_lowercase().as_str(), "toml" | "yaml" | "yml")
        {
            out.push(path);
        }
    }
    Ok(out)
}

fn read_inline_or_path(
    inline: Option<&str>,
    path: Option<&Path>,
    label: &str,
) -> Result<String, FileProviderError> {
    if let Some(s) = inline {
        return Ok(s.to_owned());
    }
    if let Some(p) = path {
        return fs::read_to_string(p).map_err(|source| FileProviderError::Io {
            path: p.to_path_buf(),
            source,
        });
    }
    Err(FileProviderError::Validation(format!(
        "{label} must specify either inline text or a file path"
    )))
}

#[cfg(test)]
mod tests {
    use super::*;
    use nozdormu_gateway_ir::ListenerProtocol;

    #[test]
    fn shorthand_builds_real_routes_and_defers_issuance_until_acceptance() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("gateway.toml");
        let cfg = GatewayFileConfig::parse_str(
            &path,
            "[reverse_proxy]\n'App.Example.org.'='127.0.0.1:8080'\nlocalhost='127.0.0.1:8081'",
        )
        .unwrap();
        let snap = cfg.compile_to_snapshot(1, 1).unwrap();
        assert_eq!(
            snap.listeners
                .iter()
                .map(|l| (l.protocol, l.port))
                .collect::<Vec<_>>(),
            [
                (ListenerProtocol::Http, 80),
                (ListenerProtocol::Https, 443),
                (ListenerProtocol::H3, 443)
            ]
        );
        assert_eq!(snap.http_routes.len(), 2);
        assert_eq!(
            snap.http_routes[0].matches[0].hostnames,
            ["app.example.org"]
        );
        assert_eq!(snap.upstreams[0].endpoints[0].addr, "127.0.0.1:8080");
        assert!(snap.any_auto_tls_active());
        assert_eq!(
            snap.auto_tls.unwrap().storage_dir,
            Some(dir.path().join(".zilliax"))
        );
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 0);
    }

    #[test]
    fn only_accepted_terminating_names_can_form_a_san_group() {
        let mut cfg = GatewayFileConfig::parse_str(
            Path::new("g.toml"),
            "[reverse_proxy]\n'a.local'='one:80'\n'b.local'='two:80'",
        )
        .unwrap();
        cfg.auto_tls = Some(AutoTlsSpec {
            enabled: true,
            domains: vec!["a.local".into(), "b.local".into()],
            ..AutoTlsSpec::default()
        });
        let spec = cfg.compile_to_snapshot(1, 1).unwrap().auto_tls.unwrap();
        let plan = spec.local.unwrap();
        assert_eq!(plan.sites()["a.local"].identity.names.len(), 2);
        cfg.auto_tls
            .as_mut()
            .unwrap()
            .domains
            .push("other.local".into());
        assert!(cfg.compile_to_snapshot(1, 1).is_err());
        cfg.features.auto_tls = nozdormu_gateway_ir::GlobalFeatureMode::Off;
        assert!(!cfg.compile_to_snapshot(1, 1).unwrap().any_auto_tls_active());
    }

    #[test]
    fn malformed_automation_cannot_turn_into_an_empty_gateway() {
        for text in [
            "[reverse_proxy]\n'*.example.org'='host:80'",
            "[reverse_proxy]\n'LOCALHOST'='a:80'\nlocalhost='b:80'",
            "[reverse_proxy]\nlocalhost='bad'",
            "[reverse_prox]\nsite='bad:80'",
            "listeners=[]\n[reverse_proxy]\nlocalhost='b:80'",
        ] {
            assert!(
                GatewayFileConfig::parse_str(Path::new("g.toml"), text).is_err(),
                "{text}"
            );
        }
    }
}
