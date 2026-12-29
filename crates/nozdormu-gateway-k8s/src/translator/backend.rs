use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use nozdormu_proto::EdgeOriginMtls;
use rustls_pki_types::DnsName;
use std::rc::Rc;
use zilliax::Trust;

use super::{
    BTreeMap, BackendResolveError, BackendTlsPolicy, ClusterSnapshotInput, ConfigMap,
    EndpointDelta, EndpointSlice, GatewayTranslator, HashMap, ReferenceGrantIndex, Secret, Service,
    UpstreamPoolId, UpstreamProtocol, Value, ns_key, service_pool_id,
};
use crate::models::{BackendObjectReference, BackendTlsValidation, ServicePort};
use nozdormu_gateway_ir::{EndpointStatus, GatewayEndpointSpec};

type ServiceKey<'a> = (&'a str, &'a str);
type PolicyKey<'a> = (ServiceKey<'a>, Option<&'a str>);

pub(super) struct Backends<'a> {
    pub(super) services: HashMap<ServiceKey<'a>, &'a Service>,
    policies: HashMap<PolicyKey<'a>, Rc<Result<BackendTls<'a>, String>>>,
}

pub(super) struct BackendTls<'a> {
    pub(super) hostname: &'a str,
    pub(super) roots: Option<EdgeOriginMtls>,
}

impl<'a> Backends<'a> {
    pub(super) fn new(
        input: &'a ClusterSnapshotInput,
        maps: &HashMap<ServiceKey<'_>, &ConfigMap>,
        secrets: &HashMap<ServiceKey<'_>, &Secret>,
    ) -> Self {
        let services = input
            .services
            .iter()
            .map(|s| (ns_key(s.metadata.namespace.as_deref(), &s.metadata.name), s))
            .collect();
        let mut ordered: Vec<_> = input.backend_tls_policies.iter().collect();
        ordered.sort_by_cached_key(|p| (p.metadata.creation_timestamp_unix(), &p.metadata.name));
        let mut policies = HashMap::new();
        for policy in ordered {
            let (ns, name) = ns_key(policy.metadata.namespace.as_deref(), &policy.metadata.name);
            let tls = policy
                .spec
                .validation
                .as_ref()
                .ok_or("missing validation")
                .and_then(|validation| {
                    let roots = validation.roots(ns, maps, secrets)?;
                    Ok(BackendTls {
                        hostname: &validation.hostname,
                        roots,
                    })
                })
                .map_err(|reason| format!("BackendTLSPolicy {ns}/{name}: {reason}"));
            let tls = Rc::new(tls);
            for target in targets(policy) {
                policies.entry(target).or_insert_with(|| Rc::clone(&tls));
            }
        }
        Self { services, policies }
    }

    pub(super) fn tls<'b>(
        &'b self,
        key: ServiceKey<'b>,
        port: Option<&'b ServicePort>,
    ) -> Result<Option<&'b BackendTls<'a>>, BackendResolveError> {
        let section = port.and_then(|p| p.name.as_deref());
        let Some(policy) = self
            .policies
            .get(&(key, section))
            .or_else(|| self.policies.get(&(key, None)))
        else {
            return Ok(None);
        };
        policy
            .as_ref()
            .as_ref()
            .map(Some)
            .map_err(|message| BackendResolveError::RefNotPermitted(message.clone()))
    }
}

fn targets(policy: &BackendTlsPolicy) -> impl Iterator<Item = PolicyKey<'_>> {
    let ns = policy.metadata.namespace.as_deref().unwrap_or("default");
    policy
        .spec
        .target_refs
        .iter()
        .filter(|target| target.group.is_empty() && target.kind == "Service")
        .map(move |target| ((ns, target.name.as_str()), target.section_name.as_deref()))
}

impl BackendTlsValidation {
    fn roots(
        &self,
        ns: &str,
        maps: &HashMap<ServiceKey<'_>, &ConfigMap>,
        secrets: &HashMap<ServiceKey<'_>, &Secret>,
    ) -> Result<Option<EdgeOriginMtls>, &'static str> {
        DnsName::try_from(self.hostname.as_str()).map_err(|_| "invalid TLS hostname")?;
        if !self.subject_alt_names.is_empty() {
            return Err("subjectAltNames requires a separate identity verifier");
        }
        match (
            self.well_known_ca_certificates.as_deref(),
            self.ca_certificate_refs.is_empty(),
        ) {
            (Some("System"), true) => return Ok(None),
            (None | Some(""), false) => (),
            _ => return Err("specify local CA references or System trust"),
        }
        let mut roots = String::new();
        for reference in &self.ca_certificate_refs {
            if reference
                .namespace
                .as_deref()
                .is_some_and(|other| other != ns)
                || reference
                    .group
                    .as_deref()
                    .is_some_and(|group| !group.is_empty())
            {
                return Err("expected a local core CA reference");
            }
            let key = (ns, reference.name.as_str());
            let decoded;
            let pem = match reference.kind.as_deref().unwrap_or("ConfigMap") {
                "ConfigMap" => maps
                    .get(&key)
                    .and_then(|cm| cm.data.get("ca.crt"))
                    .ok_or("missing ConfigMap ca.crt")?,
                "Secret" => {
                    let data = secrets
                        .get(&key)
                        .and_then(|secret| secret.data.get("ca.crt"))
                        .ok_or("missing Secret ca.crt")?;
                    decoded = String::from_utf8(
                        STANDARD
                            .decode(data.trim())
                            .map_err(|_| "invalid Secret encoding")?,
                    )
                    .map_err(|_| "invalid Secret ca.crt")?;
                    &decoded
                }
                _ => return Err("unsupported CA reference kind"),
            };
            Trust::from_pem(pem).map_err(|_| "invalid CA bundle")?;
            roots.push_str(pem);
            roots.push('\n');
        }
        Ok(Some(EdgeOriginMtls::ServerAuth(roots)))
    }
}

pub(super) fn service_port(
    service: Option<&Service>,
    requested: Option<u16>,
) -> Option<&ServicePort> {
    let ports = &service?.spec.ports;
    match requested {
        Some(number) => ports.iter().find(|port| port.port == number),
        None => ports.first(),
    }
}

pub(super) fn resolve_backend_ref(
    from_kind: &str,
    from_ns: &str,
    bref: &BackendObjectReference,
    grants: &ReferenceGrantIndex,
    sources: &Backends<'_>,
    needed_pools: &mut BTreeMap<UpstreamPoolId, (String, String, Option<u16>)>,
) -> Result<UpstreamPoolId, BackendResolveError> {
    let to_group = bref.group.as_deref().unwrap_or("");
    let to_kind = bref.kind.as_deref().unwrap_or("Service");
    if (!to_group.is_empty() && to_group != "core") || to_kind != "Service" {
        return Err(BackendResolveError::InvalidKind(format!(
            "Unsupported backendRef group/kind {to_group}/{to_kind}"
        )));
    }
    let to_ns = bref.namespace.as_deref().unwrap_or(from_ns);
    if !grants.is_allowed(
        "gateway.networking.k8s.io",
        from_kind,
        from_ns,
        to_group,
        to_kind,
        to_ns,
        &bref.name,
    ) {
        return Err(BackendResolveError::RefNotPermitted(format!(
            "ReferenceGrant missing for backend Service {to_ns}/{}",
            bref.name
        )));
    }
    let Some(svc) = sources.services.get(&(to_ns, bref.name.as_str())) else {
        return Err(BackendResolveError::BackendNotFound(format!(
            "Service {to_ns}/{} not found",
            bref.name
        )));
    };
    if let Some(p) = bref.port
        && !svc.spec.ports.is_empty()
        && !svc.spec.ports.iter().any(|sp| sp.port == p)
    {
        return Err(BackendResolveError::BackendNotFound(format!(
            "Port {p} not found on Service {to_ns}/{}",
            bref.name
        )));
    }
    let tls = sources.tls((to_ns, &bref.name), service_port(Some(svc), bref.port))?;
    if tls.is_some() && !matches!(from_kind, "HTTPRoute" | "GRPCRoute") {
        return Err(BackendResolveError::RefNotPermitted(format!(
            "{from_kind} cannot verify a BackendTLSPolicy for Service {to_ns}/{}",
            bref.name
        )));
    }
    let pool_id = service_pool_id(to_ns, &bref.name, bref.port);
    needed_pools.insert(
        pool_id.clone(),
        (to_ns.to_owned(), bref.name.clone(), bref.port),
    );
    Ok(pool_id)
}

pub(super) fn index_endpoint_slices(
    slices: &[EndpointSlice],
) -> HashMap<(&str, &str), Vec<&EndpointSlice>> {
    let mut map: HashMap<(&str, &str), Vec<&EndpointSlice>> = HashMap::new();
    for es in slices {
        if let Some(svc_name) = es.metadata.labels.get("kubernetes.io/service-name") {
            let ns = es.metadata.namespace.as_deref().unwrap_or("default");
            map.entry((ns, svc_name.as_str())).or_default().push(es);
        }
    }
    map
}

pub(super) fn collect_endpoints_for_service(
    slices: &[&EndpointSlice],
    svc_port: Option<&ServicePort>,
    requested_port: Option<u16>,
    tls: bool,
) -> Vec<GatewayEndpointSpec> {
    let mut out = Vec::new();
    let target_port_hint = svc_port.and_then(|sp| {
        sp.target_port
            .as_ref()
            .and_then(Value::as_u64)
            .and_then(|n| u16::try_from(n).ok())
    });
    let port_name_hint = svc_port.and_then(|sp| sp.name.as_deref());

    for es in slices {
        let resolved_port = es
            .ports
            .iter()
            .find(|ep| match port_name_hint {
                Some(name) => ep.name.as_deref() == Some(name),
                None => ep.port.is_some() && ep.port == target_port_hint,
            })
            .or_else(|| es.ports.first().filter(|_| port_name_hint.is_none()))
            .and_then(|ep| ep.port)
            .or(target_port_hint)
            .or(requested_port)
            .unwrap_or(80);

        for ep in &es.endpoints {
            let status =
                if ep.conditions.terminating == Some(true) && ep.conditions.serving == Some(true) {
                    EndpointStatus::Draining
                } else if ep.conditions.ready.unwrap_or(true) {
                    EndpointStatus::Ready
                } else {
                    continue;
                };
            for ip in &ep.addresses {
                let addr = if ip.contains(':') && !ip.starts_with('[') {
                    format!("[{ip}]:{resolved_port}")
                } else {
                    format!("{ip}:{resolved_port}")
                };
                out.push(GatewayEndpointSpec {
                    addr,
                    weight: 1,
                    tls,
                    status,
                });
            }
        }
    }
    out
}

pub(super) fn derive_upstream_protocol(port: Option<&ServicePort>) -> UpstreamProtocol {
    let Some(app_proto) = port.and_then(|p| p.app_protocol.as_deref()) else {
        return UpstreamProtocol::Auto;
    };
    match app_proto.to_ascii_lowercase().as_str() {
        "kubernetes.io/h2c" | "h2c" | "grpc" => UpstreamProtocol::H2c,
        "kubernetes.io/wss" | "https" | "h2" => UpstreamProtocol::H2Tls,
        "h3" | "http3" => UpstreamProtocol::H3,
        "auto-h3" | "autoh3" => UpstreamProtocol::AutoH3,
        "http" => UpstreamProtocol::Http1,
        _ => UpstreamProtocol::Auto,
    }
}

impl GatewayTranslator {
    /// Computes fast [`EndpointDelta`]s for a single updated `EndpointSlice` without rebuilding
    /// L7 routes, WAF profiles, or TLS certificates.
    #[must_use]
    pub fn translate_endpoint_slice_deltas(
        input: &ClusterSnapshotInput,
        changed_slice: &EndpointSlice,
    ) -> Vec<EndpointDelta> {
        let svc_ns = changed_slice
            .metadata
            .namespace
            .as_deref()
            .unwrap_or("default");
        let Some(svc_name) = changed_slice
            .metadata
            .labels
            .get("kubernetes.io/service-name")
            .map(String::as_str)
        else {
            return Vec::new();
        };
        let svc = input.services.iter().find(|s| {
            s.metadata.namespace.as_deref().unwrap_or("default") == svc_ns
                && s.metadata.name == svc_name
        });
        let slices: Vec<&EndpointSlice> = input
            .endpoint_slices
            .iter()
            .filter(|es| {
                es.metadata.namespace.as_deref().unwrap_or("default") == svc_ns
                    && es
                        .metadata
                        .labels
                        .get("kubernetes.io/service-name")
                        .map(String::as_str)
                        == Some(svc_name)
            })
            .collect();

        let mut deltas = Vec::new();
        let ports: Vec<Option<u16>> = svc.map_or_else(
            || vec![None],
            |s| {
                if s.spec.ports.is_empty() {
                    vec![None]
                } else {
                    s.spec.ports.iter().map(|p| Some(p.port)).collect()
                }
            },
        );
        for port_opt in ports {
            let port = service_port(svc, port_opt);
            let name = port.and_then(|port| port.name.as_deref());
            let tls = input
                .backend_tls_policies
                .iter()
                .flat_map(targets)
                .any(|(key, section)| {
                    key == (svc_ns, svc_name) && (section.is_none() || section == name)
                });
            let endpoints = collect_endpoints_for_service(
                &slices,
                port,
                port_opt,
                tls || derive_upstream_protocol(port).requires_tls(),
            );
            deltas.push(EndpointDelta::UpsertPoolEndpoints {
                pool_id: service_pool_id(svc_ns, svc_name, port_opt),
                endpoints,
            });
        }
        deltas
    }
}
