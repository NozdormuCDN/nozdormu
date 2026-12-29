mod controller;
mod issuers;
mod job;
mod policy;
pub(crate) use controller::{Controller, Desired};
mod secrets;
mod watch;
use secrets::{Journal, Key, Version};
pub(crate) use watch::WATCH_NODE;
pub use watch::{WatchAuthority, WatchConfig};

pub use policy::HttpsPolicy;
pub(crate) use policy::{AutomaticGateway, Binding};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use nozdormu_proto::{CertId, CertSource, EdgeCertificateBundle, SecretText, TenantId};
use time::OffsetDateTime;
use zilliax::{Chain, normalize_name};

use crate::Secret;

fn covers(pattern: &str, host: &str) -> bool {
    pattern == host
        || pattern.strip_prefix("*.").is_some_and(|suffix| {
            host.split_once('.')
                .is_some_and(|(_, domain)| domain == suffix)
        })
}

pub(crate) fn decode_and_validate_tls_secret(
    secret: &Secret,
    hostname: Option<&str>,
    cert_id: &str,
) -> Option<EdgeCertificateBundle> {
    if secret
        .metadata
        .annotations
        .get(secrets::MANAGER)
        .is_some_and(|owner| owner == "zilliax")
    {
        return None;
    }
    decode_tls_secret(secret, hostname, cert_id)
}

fn decode_tls_secret(
    secret: &Secret,
    hostname: Option<&str>,
    cert_id: &str,
) -> Option<EdgeCertificateBundle> {
    if secret.secret_type.as_deref() != Some("kubernetes.io/tls") {
        return None;
    }
    let decode =
        |key| String::from_utf8(BASE64_STANDARD.decode(secret.data.get(key)?.trim()).ok()?).ok();
    let chain_pem = decode("tls.crt")?;
    let key_pem = SecretText::new(decode("tls.key")?);
    let chain = Chain::from_pem(&chain_pem).ok()?;
    chain
        .certified_key(
            key_pem.expose_secret(),
            &nozdormu_proto::tls::pqc_priority_provider(),
        )
        .ok()?;
    let server = chain.server_identity(OffsetDateTime::now_utc()).ok()?;
    let subjects = if let Some(raw) = hostname {
        let name = normalize_name(raw).ok()?;
        if server.covers(&name) {
            vec![name]
        } else {
            server
                .names
                .into_iter()
                .filter(|san| covers(&name, san))
                .collect()
        }
    } else {
        server.names.into_iter().collect()
    };
    if subjects.is_empty() {
        return None;
    }
    Some(EdgeCertificateBundle {
        delivery: None,
        id: CertId::new(cert_id.to_owned()),
        tenant_id: TenantId::new(
            secret
                .metadata
                .namespace
                .as_deref()
                .unwrap_or("default")
                .to_owned(),
        ),
        subjects,
        chain_pem,
        key_pem,
        not_after_unix: server.info.not_after,
        source: CertSource::Custom,
    })
}

impl Binding {
    pub(crate) fn project(
        &self,
        id: &str,
        policy: &HttpsPolicy,
        namespace: &str,
        secrets: &std::collections::HashMap<(&str, &str), &Secret>,
        snapshot: &mut nozdormu_gateway_ir::GatewaySnapshot,
    ) {
        let operation = Key::state(policy, namespace, id, &self.gateway_uid);
        let Some(record) = secrets.get(&operation.name()) else {
            return;
        };
        let Ok(journal) = operation.decode::<Journal>(record) else {
            return;
        };
        let state = journal.state;
        if state.withdrawn || !state.intent.same_issuance(&self.intent) {
            return;
        }
        let now = OffsetDateTime::now_utc().unix_timestamp();
        if state.pending.is_some() {
            snapshot
                .https
                .proofs
                .extend(state.proofs.into_values().filter(|proof| {
                    proof.expires > now
                        && proof.host == self.host
                        && proof.method == self.intent.challenge
                        && matches!(
                            proof.method,
                            zilliax::Challenge::Http01 | zilliax::Challenge::TlsAlpn01
                        )
                }));
        }
        let serving = Key::serving(policy, id, &self.gateway_uid);
        let Some(tls) = secrets.get(&serving.name()) else {
            return;
        };
        if serving.check(tls).is_err() {
            return;
        }
        let Some(mut bundle) = decode_tls_secret(tls, Some(&self.host), id) else {
            return;
        };
        let active = state
            .active
            .as_ref()
            .is_some_and(|m| m.chain_pem == bundle.chain_pem);
        if !active
            && state
                .staged
                .as_ref()
                .is_none_or(|m| m.chain_pem != bundle.chain_pem)
        {
            return;
        }
        if active
            && journal.published.is_some()
            && journal.published == Version::read(tls).ok()
            && !self.replicas.is_empty()
            && state.intent.plan.targets == self.intent.plan.targets
            && (state.staged.is_some()
                || state
                    .intent
                    .plan
                    .targets
                    .iter()
                    .all(|target| state.observations.contains_key(target)))
        {
            snapshot
                .https
                .verified
                .insert(bundle.id.clone(), self.advertised);
        }
        bundle.source = if self.intent.plan.source == zilliax::Source::Private {
            CertSource::Private
        } else {
            CertSource::Acme
        };
        bundle.tenant_id = TenantId::new(self.intent.plan.slot.tenant.clone());
        snapshot.certificates.push(bundle);
    }
}

#[cfg(test)]
mod tests;
