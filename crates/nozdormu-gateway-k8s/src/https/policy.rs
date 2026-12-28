use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::net::IpAddr;
use std::sync::Arc;

use nozdormu_gateway_ir::{
    GatewayId, GatewaySnapshot, INVALID_BACKEND_POOL_ID, ListenerId, ListenerProtocol, RouteFilter,
    RouteId,
};
use nozdormu_proto::CertId;
use serde::{Deserialize, Serialize};
use zilliax::{
    AcmeConfig, Algorithm, Challenge, Identity, Plan, Slot, Source, fingerprint, hosted::Intent,
    normalize_name, private_by_default,
};

use super::covers;
use crate::{EndpointSlice, Gateway, TranslatorConfig};

#[doc = "Authority and replica discovery for one Gateway managed by this controller."]
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct HttpsPolicy {
    #[doc = "Namespace of the authorized Gateway and its serving Secrets."]
    pub namespace: String,
    #[doc = "Gateway name. Recreating it creates a distinct ownership scope."]
    pub gateway: String,
    #[doc = "Service selecting Edge replicas in the controller namespace."]
    pub service: String,
    #[doc = "Route namespaces mapped to their authorized DNS zones."]
    pub grants: BTreeMap<String, BTreeSet<String>>,
    #[doc = "Additional zones using the private site authority."]
    #[serde(default)]
    pub private_domains: BTreeSet<String>,
    #[doc = "Signing algorithm for leaf keys."]
    #[serde(default)]
    pub algorithm: Algorithm,
    #[doc = "Directory and challenge settings for public sites."]
    #[serde(default)]
    pub acme: AcmeConfig,
}

impl HttpsPolicy {
    #[doc = "Check policy names, grants, account settings and trust before launching the provider."]
    #[doc = "# Errors"]
    #[doc = "Returns a policy error for an invalid scope or ACME configuration."]
    pub fn validate(&self) -> zilliax::Result<()> {
        for name in [&self.namespace, &self.gateway, &self.service]
            .into_iter()
            .chain(self.grants.keys())
        {
            if normalize_name(name)? != *name || name.contains(['*', ':']) {
                return Err(zilliax::Error::Policy("invalid Kubernetes resource name"));
            }
        }
        for zone in self.grants.values().flatten().chain(&self.private_domains) {
            if zone != "*" && (normalize_name(zone)? != *zone || zone.contains('*')) {
                return Err(zilliax::Error::Policy("invalid DNS zone grant"));
            }
        }
        self.acme.validate()?;
        zilliax::Trust::from_path(self.acme.directory_root.as_deref())?;
        zilliax::Trust::from_path(self.acme.certificate_root.as_deref())?;
        Ok(())
    }
}

fn granted(zones: &BTreeSet<String>, subject: &str) -> bool {
    let host = subject.trim_start_matches("*.");
    zones.iter().any(|zone| {
        zone == "*"
            || host == zone
            || host
                .strip_suffix(zone)
                .is_some_and(|prefix| prefix.ends_with('.'))
    })
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Binding {
    pub host: String,
    pub gateway_uid: String,
    pub gateway_generation: i64,
    pub intent: Intent,
    pub http_port: u16,
    pub https_port: u16,
    pub advertised: u16,
    pub replicas: Arc<BTreeMap<String, IpAddr>>,
}

pub(crate) struct AutomaticGateway<'a> {
    pub policy: &'a HttpsPolicy,
    pub port: u16,
    gateway: &'a Gateway,
    uid: &'a str,
}

impl Gateway {
    pub(super) fn automatic_https_port(&self) -> Option<u16> {
        let annotations = &self.metadata.annotations;
        if annotations.get("gateway.nozdormu.io/automatic-https")? != "true" {
            return None;
        }
        annotations
            .get("gateway.nozdormu.io/https-port")
            .map_or(Some(443), |s| s.parse().ok())
    }
}

impl<'a> AutomaticGateway<'a> {
    pub(crate) fn select(gateways: &[&'a Gateway], config: &'a TranslatorConfig) -> Option<Self> {
        let policy = config
            .auto_tls
            .as_ref()
            .filter(|_| config.global_features.auto_tls.allows_activation())?;
        let gateway = gateways.iter().copied().find(|gw| {
            gw.metadata.name == policy.gateway
                && gw.metadata.namespace.as_ref() == Some(&policy.namespace)
        })?;
        let uid = gateway
            .metadata
            .uid
            .as_deref()
            .filter(|uid| !uid.is_empty())?;
        let port = gateway.automatic_https_port()?;
        if port == 0
            || gateways.iter().any(|gw| {
                (!config.auto_provision_service || gw.metadata.uid.as_deref() == Some(uid))
                    && gw
                        .spec
                        .listeners
                        .iter()
                        .any(|l| l.port == port && !l.protocol.eq_ignore_ascii_case("UDP"))
            })
        {
            return None;
        }
        Some(Self {
            policy,
            port,
            gateway,
            uid,
        })
    }

    pub(crate) fn key(&self) -> (&'a str, &'a str, u16) {
        (&self.policy.namespace, &self.policy.gateway, self.port)
    }

    fn binding(
        &self,
        tenant: &str,
        host: &str,
        http: u16,
        https: u16,
        replicas: Arc<BTreeMap<String, IpAddr>>,
    ) -> zilliax::Result<Binding> {
        let mut identity = Identity::server([host])?;
        identity.algorithm = self.policy.algorithm;
        let (source, challenge) =
            if private_by_default(host) || granted(&self.policy.private_domains, host) {
                (Source::Private, Challenge::Auto)
            } else {
                let method = self.policy.acme.select(&identity)?;
                (
                    Source::Acme {
                        directory: self.policy.acme.directory.clone(),
                    },
                    method,
                )
            };
        let scope = fingerprint(
            format!("{}/{tenant}/{host}/{:?}", self.uid, identity.algorithm).as_bytes(),
        );
        let name = format!("zilliax-{}", &scope[..32]);
        let plan = Plan {
            slot: Slot::new(tenant, self.uid, &name)?,
            identity,
            source,
            targets: replicas.keys().cloned().collect(),
        };
        Ok(Binding {
            host: host.to_owned(),
            gateway_uid: self.uid.to_owned(),
            gateway_generation: self.gateway.metadata.generation.unwrap_or_default(),
            intent: Intent::new(plan, challenge, Algorithm::P256)?,
            http_port: http,
            https_port: https,
            advertised: self.port,
            replicas,
        })
    }

    pub(crate) fn compile(
        &self,
        snapshot: &mut GatewaySnapshot,
        eligible: &HashSet<RouteId>,
        slices: &[&EndpointSlice],
        https: u16,
    ) -> BTreeMap<String, Binding> {
        let replicas = Arc::new(ready_replicas(slices, https));
        let scope = format!("{}/{}/", self.policy.namespace, self.policy.gateway);
        let mut candidates = BTreeMap::new();
        let mut conflicts = HashSet::new();
        for route in &mut snapshot.http_routes {
            if !eligible.contains(&route.id)
                || !route
                    .gateway_id
                    .as_ref()
                    .is_some_and(|id| id.as_str().starts_with(&scope))
                || route
                    .backends
                    .iter()
                    .any(|backend| backend.pool_id.as_str() == INVALID_BACKEND_POOL_ID)
                || !route.backends.iter().any(|b| b.weight > 0)
                || route
                    .filters
                    .iter()
                    .any(|f| matches!(f, RouteFilter::RequestRedirect { .. }))
            {
                continue;
            }
            let Some(http) = route.listener_port else {
                continue;
            };
            let Some(grants) = self.policy.grants.get(&route.namespace) else {
                continue;
            };
            for host in route.matches.iter().flat_map(|m| &m.hostnames) {
                if host == "*"
                    || !granted(grants, host)
                    || snapshot.listeners.iter().any(|listener| {
                        matches!(
                            listener.protocol,
                            ListenerProtocol::Tls | ListenerProtocol::Https
                        ) && (listener.hostnames.is_empty()
                            || listener
                                .hostnames
                                .iter()
                                .any(|other| covers(other, host) || covers(host, other)))
                    })
                {
                    continue;
                }
                let binding = match self.binding(
                    &route.namespace,
                    host,
                    http,
                    https,
                    Arc::clone(&replicas),
                ) {
                    Ok(binding) => binding,
                    Err(error) => {
                        tracing::warn!(host, %error,"rejected automatic HTTPS binding");
                        continue;
                    }
                };
                if candidates.get(host).is_some_and(|other| *other != binding) {
                    conflicts.insert(host.clone());
                }
                route.policy.automatic_https.insert(
                    host.clone(),
                    CertId::new(binding.intent.plan.slot.name.clone()),
                );
                candidates.insert(host.clone(), binding);
            }
        }
        for (host, binding) in &candidates {
            if let Some((_, suffix)) = host.split_once('.') {
                let wildcard = format!("*.{suffix}");
                if let Some(other) = candidates.get(&wildcard)
                    && other.intent.plan.slot.tenant != binding.intent.plan.slot.tenant
                {
                    conflicts.extend([host.clone(), wildcard]);
                }
            }
        }
        attach_https(snapshot, &conflicts, https);
        candidates
            .into_iter()
            .filter(|(name, _)| !conflicts.contains(name))
            .map(|(_, b)| (b.intent.plan.slot.name.clone(), b))
            .collect()
    }
}

fn ready_replicas(slices: &[&EndpointSlice], https: u16) -> BTreeMap<String, IpAddr> {
    let mut replicas = BTreeMap::new();
    for endpoint in slices.iter().flat_map(|slice| &slice.endpoints) {
        let conditions = &endpoint.conditions;
        if conditions.ready == Some(false)
            || conditions.serving == Some(false)
            || conditions.terminating == Some(true)
        {
            continue;
        }
        let uid = endpoint
            .target_ref
            .as_ref()
            .and_then(|obj| obj.uid.as_deref())
            .unwrap_or_default();
        for address in &endpoint.addresses {
            if let Ok(ip) = address.parse::<IpAddr>() {
                let id = fingerprint(format!("{uid}/{ip}/{https}").as_bytes());
                replicas.insert(id, ip);
            }
        }
    }
    replicas
}

fn attach_https(snapshot: &mut GatewaySnapshot, conflicts: &HashSet<String>, https: u16) {
    let mut tls_listeners = BTreeMap::new();
    let mut tls_routes = Vec::new();
    for route in &mut snapshot.http_routes {
        let names = &mut route.policy.automatic_https;
        names.retain(|host, _| !conflicts.contains(host));
        if names.is_empty() {
            continue;
        }
        let Some(http) = snapshot.listeners.iter().find(|l| {
            route
                .gateway_id
                .as_ref()
                .is_some_and(|id| l.id.as_str() == id.as_str())
        }) else {
            continue;
        };
        let id = format!("{}:https", http.id.as_str());
        let tls = tls_listeners.entry(id.clone()).or_insert_with(|| {
            let mut listener = http.clone();
            listener.protocol = ListenerProtocol::Https;
            listener.port = https;
            listener.id = ListenerId::new(id.clone());
            listener.hostnames.clear();
            listener
        });
        tls.hostnames.extend(names.keys().cloned());
        let mut copy = route.clone();
        copy.gateway_id = Some(GatewayId::new(id));
        copy.id = RouteId::new(format!("https:{}", route.id.as_str()));
        copy.listener_port = Some(https);
        for matcher in &mut copy.matches {
            let ranks = std::mem::take(&mut matcher.host_precedence_ranks);
            let mut i = 0;
            matcher.hostnames.retain(|host| {
                let keep = route.policy.automatic_https.contains_key(host);
                if keep && let Some(rank) = ranks.get(i) {
                    matcher.host_precedence_ranks.push(*rank);
                }
                i += 1;
                keep
            });
        }
        copy.matches.retain(|m| !m.hostnames.is_empty());
        tls_routes.push(copy);
    }
    for mut listener in tls_listeners.into_values() {
        listener.hostnames.sort();
        listener.hostnames.dedup();
        snapshot.listeners.push(listener);
    }
    snapshot.http_routes.extend(tls_routes);
}
