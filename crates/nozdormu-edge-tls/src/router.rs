//! Hot-reloadable SNI, single-label wildcard, and IP dual-certificate router.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Arc;

use crate::{ServingListeners, ServingProbe};
use arc_swap::{ArcSwap, ArcSwapOption};
use nozdormu_proto::{
    CertId, CertificateDelivery, CertificateReceiptV1, EdgeCertificateBundle, Revision,
};
use rustls::SignatureScheme;
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use time::OffsetDateTime;
use zilliax::gateway::AutomaticHttps;
use zilliax::listener::CertificateSet;

use crate::error::TlsError;
use nozdormu_gateway_ir::server_key;

/// Immutable routing snapshot held inside [`SniCertRouter`].
#[derive(Debug, Default, Clone)]
pub struct CertRoutingTable {
    exact: HashMap<String, CertificateSet>,
    wildcard: HashMap<String, CertificateSet>,
    ip_certs: HashMap<IpAddr, CertificateSet>,
    fallback: CertificateSet,
    deployments: HashMap<CertId, Arc<Deployment>>,
    gateway_ports: HashMap<CertId, (u16, i64)>,
}

#[doc = "One authorized delivery in an immutable routing table."]
#[derive(Debug)]
pub struct Deployment {
    id: CertId,
    subjects: Vec<String>,
    delivery: CertificateDelivery,
    probe: Arc<ServingProbe>,
    observed: ArcSwapOption<(Arc<ServingListeners>, Arc<CertificateReceiptV1>)>,
}

impl Deployment {
    #[doc = "Verify the exact deployed leaf, publishing readiness only for this table entry."]
    #[doc = "# Errors"]
    #[doc = "Fails when any enabled listener or protocol cannot present this certificate."]
    pub async fn observe(
        &self,
        listeners: &Arc<ServingListeners>,
        revision: Revision,
    ) -> Result<Arc<CertificateReceiptV1>, TlsError> {
        if let Some(observed) = self.observed.load().as_ref()
            && Arc::ptr_eq(&observed.0, listeners)
        {
            return Ok(Arc::clone(&observed.1));
        }
        let observed = self.probe.verify(listeners, &self.subjects).await?;
        let receipt = Arc::new(CertificateReceiptV1 {
            id: self.id.clone(),
            revision,
            operation: self.delivery.operation.clone(),
            deployment: self.delivery.deployment,
            fingerprint: self.probe.info().fingerprint.clone(),
            listener: observed.listener,
            protocol: observed.protocol.to_owned(),
        });
        self.observed.store(Some(Arc::new((
            Arc::clone(listeners),
            Arc::clone(&receipt),
        ))));
        Ok(receipt)
    }
}

impl CertRoutingTable {
    #[doc = "Build the SNI table and redirect policy from one authenticated gateway revision."]
    #[doc = "# Errors"]
    #[doc = "Rejects incorrect key material before publishing the revision."]
    pub fn from_gateway(snapshot: &nozdormu_gateway_ir::GatewaySnapshot) -> Result<Self, TlsError> {
        Self::build(&snapshot.certificates, None, Some(&snapshot.https.verified))
    }

    #[doc = "Authorized projections installed with this revision."]
    pub fn deployments(&self) -> impl Iterator<Item = &Arc<Deployment>> {
        self.deployments.values()
    }

    #[doc = "A live TCP port for an unexpired, verified automatic site binding."]
    #[must_use]
    pub fn verified_port(&self, id: &CertId) -> Option<u16> {
        let now = OffsetDateTime::now_utc().unix_timestamp();
        if let Some((port, expires)) = self.gateway_ports.get(id) {
            return (now < *expires).then_some(*port);
        }
        let deployment = self.deployments.get(id)?;
        let verified = deployment.observed.load();
        let (_, endpoint) = verified.as_deref()?;
        let info = deployment.probe.info();
        (endpoint.protocol != "h3" && (info.not_before..info.not_after).contains(&now))
            .then_some(endpoint.listener.port())
    }

    /// Creates an empty certificate routing table.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Sets the optional fallback certificate returned when no SNI or IP entry matches.
    #[doc = "# Errors"]
    #[doc = "Rejects an invalid leaf."]
    pub fn with_fallback(self, cert: Option<Arc<CertifiedKey>>) -> Result<Self, TlsError> {
        self.with_fallback_certs(cert)
    }

    #[doc = "Set the fallback certificates by signature family."]
    #[doc = "# Errors"]
    #[doc = "Rejects an invalid leaf."]
    pub fn with_fallback_certs(
        mut self,
        certs: impl IntoIterator<Item = Arc<CertifiedKey>>,
    ) -> Result<Self, TlsError> {
        self.fallback = CertificateSet::default();
        for cert in certs {
            if self.fallback.insert(cert)?.is_some() {
                return Err(zilliax::Error::Invalid("duplicate fallback signature family").into());
            }
        }
        Ok(self)
    }

    #[doc = "Replace a fallback certificate in its signature family."]
    #[doc = "# Errors"]
    #[doc = "Rejects an invalid leaf."]
    pub fn insert_fallback(&mut self, cert: Arc<CertifiedKey>) -> Result<(), TlsError> {
        self.fallback.insert(cert)?;
        Ok(())
    }

    /// Merges entries from `other` into `self`, replacing matching signature families without
    /// wiping unrelated families or entries.
    pub fn merge_from(&mut self, other: &Self) {
        self.gateway_ports.extend(other.gateway_ports.clone());
        self.deployments.extend(other.deployments.clone());
        for (host, slot) in &other.exact {
            let dst = self.exact.entry(host.clone()).or_default();
            dst.merge_from(slot);
        }
        for (base, slot) in &other.wildcard {
            let dst = self.wildcard.entry(base.clone()).or_default();
            dst.merge_from(slot);
        }
        for (ip, slot) in &other.ip_certs {
            let dst = self.ip_certs.entry(*ip).or_default();
            dst.merge_from(slot);
        }
        self.fallback.merge_from(&other.fallback);
    }

    #[doc = "Register an external PEM identity under its authorized bindings."]
    #[doc = "# Errors"]
    #[doc = "Rejects ineligible leaves, uncovered bindings and mismatched keys."]
    pub fn with_pem(
        mut self,
        subjects: &[String],
        chain: &str,
        key: &str,
    ) -> Result<Self, TlsError> {
        let (cert, _) = server_key(chain, key, subjects)?;
        for subject in subjects {
            if self.subject_slot(subject)?.insert(cert.clone())?.is_some() {
                return Err(zilliax::Error::Invalid("ambiguous server certificate binding").into());
            }
        }
        Ok(self)
    }

    fn subject_slot(&mut self, subject: &str) -> Result<&mut CertificateSet, TlsError> {
        if subject == "*" {
            return Ok(&mut self.fallback);
        }
        let normalized = zilliax::normalize_name(subject)?;
        if let Ok(ip) = normalized.parse::<IpAddr>() {
            return Ok(self.ip_certs.entry(ip).or_default());
        }
        if let Some(base) = normalized.strip_prefix("*.") {
            return Ok(self.wildcard.entry(base.to_owned()).or_default());
        }
        Ok(self.exact.entry(normalized).or_default())
    }

    #[doc = "Register a certificate for a fallback, single-label wildcard, hostname or IP."]
    #[doc = "# Errors"]
    #[doc = "Rejects an invalid subject or leaf."]
    pub fn insert_subject(
        &mut self,
        subject: &str,
        cert: Arc<CertifiedKey>,
    ) -> Result<(), TlsError> {
        self.subject_slot(subject)?.insert(cert)?;
        Ok(())
    }

    #[doc = "Register an exact hostname."]
    #[doc = "# Errors"]
    #[doc = "Rejects an invalid leaf."]
    pub fn insert_exact(
        &mut self,
        hostname: &str,
        cert: Arc<CertifiedKey>,
    ) -> Result<(), TlsError> {
        self.exact
            .entry(normalize_host(hostname))
            .or_default()
            .insert(cert)?;
        Ok(())
    }

    #[doc = "Register a single-label wildcard for the given domain."]
    #[doc = "# Errors"]
    #[doc = "Rejects an invalid leaf."]
    pub fn insert_wildcard(
        &mut self,
        base_domain: &str,
        cert: Arc<CertifiedKey>,
    ) -> Result<(), TlsError> {
        let base = base_domain.strip_prefix("*.").unwrap_or(base_domain);
        self.wildcard
            .entry(normalize_host(base))
            .or_default()
            .insert(cert)?;
        Ok(())
    }

    #[doc = "Register an IP address."]
    #[doc = "# Errors"]
    #[doc = "Rejects an invalid leaf."]
    pub fn insert_ip(&mut self, ip: IpAddr, cert: Arc<CertifiedKey>) -> Result<(), TlsError> {
        self.ip_certs.entry(ip).or_default().insert(cert)?;
        Ok(())
    }

    /// Builds a [`CertRoutingTable`] from edge certificate bundles and an optional fallback cert.
    ///
    /// # Errors
    ///
    /// Returns [`TlsError`] if any certificate bundle fails PEM parsing or key verification.
    pub fn from_bundles(
        bundles: &[EdgeCertificateBundle],
        fallback: Option<Arc<CertifiedKey>>,
    ) -> Result<Self, TlsError> {
        Self::build(bundles, fallback, None)
    }

    fn build(
        bundles: &[EdgeCertificateBundle],
        fallback: Option<Arc<CertifiedKey>>,
        verified: Option<&std::collections::BTreeMap<CertId, u16>>,
    ) -> Result<Self, TlsError> {
        let mut table = Self::new().with_fallback(fallback)?;
        for bundle in bundles {
            let (cert, server) = match server_key(
                &bundle.chain_pem,
                bundle.key_pem.expose_secret(),
                &bundle.subjects,
            ) {
                Ok(key) => key,
                Err(zilliax::Error::Expired) => continue,
                Err(error) => return Err(error.into()),
            };
            let info = server.info;
            if let Some(port) = verified.and_then(|ports| ports.get(&bundle.id)) {
                table
                    .gateway_ports
                    .insert(bundle.id.clone(), (*port, info.not_after));
            }
            if let Some(delivery) = &bundle.delivery {
                let entry = Deployment {
                    id: bundle.id.clone(),
                    subjects: bundle.subjects.clone(),
                    delivery: delivery.clone(),
                    probe: ServingProbe::new(
                        nozdormu_proto::tls::pqc_priority_provider(),
                        &cert,
                        info,
                    )?,
                    observed: ArcSwapOption::empty(),
                };
                table.deployments.insert(bundle.id.clone(), Arc::new(entry));
            }
            for subject in &bundle.subjects {
                table.insert_subject(subject, Arc::clone(&cert))?;
            }
        }
        Ok(table)
    }

    fn resolve_host_slot(&self, host: &str) -> Option<&CertificateSet> {
        let normalized = normalize_host(host);
        if let Some(slot) = self.exact.get(&normalized) {
            return Some(slot);
        }
        if let Some((label, parent)) = normalized.split_once('.')
            && !label.is_empty()
            && let Some(slot) = self.wildcard.get(parent)
        {
            return Some(slot);
        }
        if let Ok(ip) = normalized.parse::<IpAddr>()
            && let Some(slot) = self.ip_certs.get(&ip)
        {
            return Some(slot);
        }
        (!self.fallback.is_empty()).then_some(&self.fallback)
    }

    /// Resolves a certificate for a host string (exact -> single-label wildcard -> IP -> fallback).
    #[must_use]
    pub fn resolve_host(&self, host: &str) -> Option<Arc<CertifiedKey>> {
        self.resolve_host_for_schemes(host, &[])
    }

    /// Resolves a certificate for a host string using strict slot precedence
    /// (`exact > single-label wildcard > IP > fallback`), then selecting a compatible certificate
    /// within the matched slot (`ML_DSA_87 > ML_DSA_65 > ML_DSA_44 > Classical`).
    #[must_use]
    pub fn resolve_host_for_schemes(
        &self,
        host: &str,
        offered: &[SignatureScheme],
    ) -> Option<Arc<CertifiedKey>> {
        self.resolve_host_slot(host)
            .and_then(|slot| slot.select(offered, OffsetDateTime::now_utc()))
    }

    /// Resolves a certificate strictly for an IP address without falling back.
    #[must_use]
    pub fn get_ip(&self, ip: IpAddr) -> Option<Arc<CertifiedKey>> {
        self.get_ip_for_schemes(ip, &[])
    }

    /// Resolves a certificate strictly for an IP address matching `offered` signature schemes
    /// without falling back.
    #[must_use]
    pub fn get_ip_for_schemes(
        &self,
        ip: IpAddr,
        offered: &[SignatureScheme],
    ) -> Option<Arc<CertifiedKey>> {
        self.ip_certs
            .get(&ip)
            .and_then(|slot| slot.select(offered, OffsetDateTime::now_utc()))
    }

    /// Resolves a certificate for an IP address, falling back to `fallback` if absent.
    #[must_use]
    pub fn resolve_ip(&self, ip: IpAddr) -> Option<Arc<CertifiedKey>> {
        self.resolve_ip_for_schemes(ip, &[])
    }

    /// Resolves a certificate for an IP address using strict slot precedence (`IP > fallback`),
    /// then selecting a compatible certificate within the matched slot for `offered`.
    #[must_use]
    pub fn resolve_ip_for_schemes(
        &self,
        ip: IpAddr,
        offered: &[SignatureScheme],
    ) -> Option<Arc<CertifiedKey>> {
        let slot = self
            .ip_certs
            .get(&ip)
            .or_else(|| (!self.fallback.is_empty()).then_some(&self.fallback))?;
        slot.select(offered, OffsetDateTime::now_utc())
    }

    /// Returns the fallback certificate if configured.
    #[must_use]
    pub fn fallback(&self) -> Option<Arc<CertifiedKey>> {
        self.fallback_for_schemes(&[])
    }

    /// Returns a certificate from the fallback slot compatible with `offered` signature schemes.
    #[must_use]
    pub fn fallback_for_schemes(&self, offered: &[SignatureScheme]) -> Option<Arc<CertifiedKey>> {
        (!self.fallback.is_empty())
            .then_some(&self.fallback)
            .and_then(|slot| slot.select(offered, OffsetDateTime::now_utc()))
    }
}

/// Lock-free hot-reloadable SNI, wildcard, and IP certificate router implementing
/// [`ResolvesServerCert`].
#[derive(Debug, Default)]
pub struct SniCertRouter {
    table: ArcSwap<CertRoutingTable>,
    automatic: ArcSwapOption<AutomaticHttps>,
    local_fallback: ArcSwapOption<CertificateSet>,
}

impl SniCertRouter {
    #[doc = "Replace local defaults independently of controller and gateway publications."]
    #[doc = "# Errors"]
    #[doc = "The complete set must contain a valid leaf per supplied signature family."]
    pub fn set_fallback_certs(
        &self,
        certs: impl IntoIterator<Item = Arc<CertifiedKey>>,
    ) -> Result<(), TlsError> {
        let defaults = CertRoutingTable::new().with_fallback_certs(certs)?.fallback;
        self.local_fallback
            .store((!defaults.is_empty()).then(|| Arc::new(defaults)));
        Ok(())
    }

    fn select_or_default(
        &self,
        slot: Option<&CertificateSet>,
        offered: &[SignatureScheme],
    ) -> Option<Arc<CertifiedKey>> {
        let now = OffsetDateTime::now_utc();
        if let Some(slot) = slot.filter(|slot| !slot.is_empty()) {
            return slot.select(offered, now);
        }
        self.local_fallback.load().as_ref()?.select(offered, now)
    }

    #[doc = "Publish or detach the local automatic HTTPS view for TCP and QUIC."]
    pub fn set_automatic_https(&self, view: Option<AutomaticHttps>) {
        self.automatic.store(view.map(Arc::new));
    }

    #[doc = "Currently accepted automatic bindings."]
    #[must_use]
    pub fn automatic_https(&self) -> Option<Arc<AutomaticHttps>> {
        self.automatic.load_full()
    }

    fn managed(&self, host: &str) -> Option<Arc<CertifiedKey>> {
        self.automatic.load().as_ref()?.certificate(host)
    }

    /// Creates an empty [`SniCertRouter`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Creates a [`SniCertRouter`] initialized with the provided routing table.
    #[must_use]
    pub fn with_table(table: CertRoutingTable) -> Self {
        Self {
            table: ArcSwap::from_pointee(table),
            automatic: ArcSwapOption::empty(),
            local_fallback: ArcSwapOption::empty(),
        }
    }

    /// Atomically replaces the active routing table.
    pub fn reload(&self, mut table: CertRoutingTable) {
        let previous = self.table.load();
        for (id, next) in &mut table.deployments {
            if let Some(prior) = previous.deployments.get(id)
                && prior.delivery == next.delivery
                && prior.subjects == next.subjects
                && prior.probe.info() == next.probe.info()
            {
                *next = Arc::clone(prior);
            }
        }
        self.table.store(Arc::new(table));
    }

    /// Returns a cloned snapshot of the active [`CertRoutingTable`].
    #[must_use]
    pub fn snapshot_table(&self) -> Arc<CertRoutingTable> {
        self.table.load_full()
    }

    /// Rebuilds and atomically swaps the routing table from edge certificate bundles.
    ///
    /// # Errors
    ///
    /// Returns [`TlsError`] if any certificate fails parsing or validation; existing table remains
    /// untouched on error.
    pub fn reload_from_bundles(
        &self,
        bundles: &[EdgeCertificateBundle],
        fallback: Option<Arc<CertifiedKey>>,
    ) -> Result<(), TlsError> {
        let table = CertRoutingTable::from_bundles(bundles, fallback)?;
        self.reload(table);
        Ok(())
    }

    /// Resolves a certificate for a host string (exact -> single-label wildcard -> IP -> fallback).
    #[must_use]
    pub fn resolve_host(&self, host: &str) -> Option<Arc<CertifiedKey>> {
        self.resolve_host_for_schemes(host, &[])
    }

    /// Resolves a certificate for a host string matching `offered` signature schemes.
    #[must_use]
    pub fn resolve_host_for_schemes(
        &self,
        host: &str,
        offered: &[SignatureScheme],
    ) -> Option<Arc<CertifiedKey>> {
        if let Some(key) = self.managed(host) {
            return (offered.is_empty() || key.key.choose_scheme(offered).is_some()).then_some(key);
        }
        self.select_or_default(self.table.load().resolve_host_slot(host), offered)
    }

    /// Resolves a certificate for an IP address (falling back to the fallback cert if configured).
    #[must_use]
    pub fn resolve_ip(&self, ip: IpAddr) -> Option<Arc<CertifiedKey>> {
        self.resolve_ip_for_schemes(ip, &[])
    }

    /// Resolves a certificate for an IP address matching `offered` signature schemes.
    #[must_use]
    pub fn resolve_ip_for_schemes(
        &self,
        ip: IpAddr,
        offered: &[SignatureScheme],
    ) -> Option<Arc<CertifiedKey>> {
        self.select_ip(ip, offered, true)
    }

    /// Looks up an explicit IP certificate without returning the fallback cert.
    #[must_use]
    pub fn lookup_exact_ip(&self, ip: IpAddr) -> Option<Arc<CertifiedKey>> {
        self.lookup_exact_ip_for_schemes(ip, &[])
    }

    /// Looks up an explicit IP certificate matching `offered` signature schemes without returning
    /// the fallback cert.
    #[must_use]
    pub fn lookup_exact_ip_for_schemes(
        &self,
        ip: IpAddr,
        offered: &[SignatureScheme],
    ) -> Option<Arc<CertifiedKey>> {
        self.select_ip(ip, offered, false)
    }

    fn select_ip(
        &self,
        ip: IpAddr,
        offered: &[SignatureScheme],
        fallback: bool,
    ) -> Option<Arc<CertifiedKey>> {
        let table = self.table.load();
        if let Some(slot) = table.ip_certs.get(&ip) {
            return slot.select(offered, OffsetDateTime::now_utc());
        }
        if let Some(key) = self.managed(&ip.to_string()) {
            return (offered.is_empty() || key.key.choose_scheme(offered).is_some()).then_some(key);
        }
        if fallback {
            self.select_or_default(Some(&table.fallback), offered)
        } else {
            None
        }
    }

    /// Resolves a certificate using SNI if present, or `local_ip` if SNI is absent, then fallback.
    #[must_use]
    pub fn resolve_with_local_ip(
        &self,
        server_name: Option<&str>,
        local_ip: Option<IpAddr>,
    ) -> Option<Arc<CertifiedKey>> {
        self.resolve_with_local_ip_and_schemes(server_name, local_ip, &[])
    }

    /// Resolves a certificate using SNI if present, or `local_ip` if SNI is absent, then fallback,
    /// selecting a compatible certificate within the winning slot for `offered`.
    #[must_use]
    pub fn resolve_with_local_ip_and_schemes(
        &self,
        server_name: Option<&str>,
        local_ip: Option<IpAddr>,
        offered: &[SignatureScheme],
    ) -> Option<Arc<CertifiedKey>> {
        match (server_name, local_ip) {
            (Some(host), _) => self.resolve_host_for_schemes(host, offered),
            (None, Some(ip)) => self.resolve_ip_for_schemes(ip, offered),
            (None, None) => self.select_or_default(Some(&self.table.load().fallback), offered),
        }
    }
}

impl ResolvesServerCert for SniCertRouter {
    fn resolve(&self, client_hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        self.resolve_with_local_ip_and_schemes(
            client_hello.server_name(),
            None,
            client_hello.signature_schemes(),
        )
    }
}

fn normalize_host(host: &str) -> String {
    host.trim()
        .strip_suffix('.')
        .unwrap_or_else(|| host.trim())
        .to_ascii_lowercase()
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr};

    use rcgen::{CertifiedKey as RcgenCertifiedKey, generate_simple_self_signed};

    use super::*;
    use crate::pem::certified_key_from_pem_strs;

    fn make_test_cert(san: &str) -> Arc<CertifiedKey> {
        let RcgenCertifiedKey { cert, signing_key } =
            generate_simple_self_signed(vec![san.to_owned()]).expect("self-signed cert");
        certified_key_from_pem_strs(&cert.pem(), &signing_key.serialize_pem())
            .expect("valid certified key")
    }

    #[test]
    fn local_fallback_survives_remote_revisions_and_keeps_exact_precedence() {
        let router = SniCertRouter::new();
        let initial = make_test_cert("default.example.org");
        let rotated = make_test_cert("default.example.org");
        let exact = make_mldsa_cert("only.example.org", &rcgen::PKCS_ML_DSA_65);
        router.set_fallback_certs([initial.clone()]).unwrap();
        let mut table = CertRoutingTable::new();
        table
            .insert_subject("only.example.org", exact.clone())
            .unwrap();
        router.reload(table);
        assert!(Arc::ptr_eq(
            &router.resolve_host("other.example.org").unwrap(),
            &initial
        ));
        assert!(
            router
                .resolve_host_for_schemes(
                    "only.example.org",
                    &[SignatureScheme::ECDSA_NISTP256_SHA256]
                )
                .is_none()
        );
        router.set_fallback_certs([rotated.clone()]).unwrap();
        assert!(Arc::ptr_eq(
            &router.resolve_host("only.example.org").unwrap(),
            &exact
        ));
        router.reload(CertRoutingTable::new());
        assert!(Arc::ptr_eq(
            &router.resolve_ip(Ipv4Addr::LOCALHOST.into()).unwrap(),
            &rotated
        ));
        assert!(Arc::ptr_eq(
            &router.resolve_with_local_ip(None, None).unwrap(),
            &rotated
        ));
    }

    #[test]
    fn exact_wildcard_single_label_ip_and_fallback_match() {
        let exact_cert = make_test_cert("api.example.com");
        let wildcard_cert = make_test_cert("*.example.com");
        let ip_cert = make_test_cert("127.0.0.1");
        let fallback_cert = make_test_cert("fallback.local");

        let mut table = CertRoutingTable::new()
            .with_fallback(Some(Arc::clone(&fallback_cert)))
            .expect("valid test identity");
        table
            .insert_subject("api.example.com", Arc::clone(&exact_cert))
            .expect("valid test identity");
        table
            .insert_subject("*.example.com", Arc::clone(&wildcard_cert))
            .expect("valid test identity");
        table
            .insert_subject("127.0.0.1", Arc::clone(&ip_cert))
            .expect("valid test identity");

        let router = SniCertRouter::with_table(table);

        // Exact takes precedence over wildcard
        assert!(Arc::ptr_eq(
            &router.resolve_host("API.EXAMPLE.COM.").expect("exact"),
            &exact_cert
        ));
        // Single-label wildcard matches one subdomain label
        assert!(Arc::ptr_eq(
            &router.resolve_host("www.example.com").expect("wildcard"),
            &wildcard_cert
        ));
        // Multi-label does NOT match *.example.com -> falls back
        assert!(Arc::ptr_eq(
            &router
                .resolve_host("a.b.example.com")
                .expect("multi-label fallback"),
            &fallback_cert
        ));
        // Bare apex does NOT match *.example.com -> falls back
        assert!(Arc::ptr_eq(
            &router.resolve_host("example.com").expect("apex fallback"),
            &fallback_cert
        ));
        // IP lookup via local IP without SNI
        assert!(Arc::ptr_eq(
            &router
                .resolve_with_local_ip(None, Some(IpAddr::V4(Ipv4Addr::LOCALHOST)))
                .expect("ip cert"),
            &ip_cert
        ));
        // Unknown IP without SNI falls back
        assert!(Arc::ptr_eq(
            &router
                .resolve_with_local_ip(None, Some(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))))
                .expect("unknown ip fallback"),
            &fallback_cert
        ));
    }

    fn make_mldsa_cert(san: &str, alg: &'static rcgen::SignatureAlgorithm) -> Arc<CertifiedKey> {
        let mut params = rcgen::CertificateParams::new(vec![san.to_owned()]).expect("params");
        params.key_usages = vec![rcgen::KeyUsagePurpose::DigitalSignature];
        params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ServerAuth];
        let key = rcgen::KeyPair::generate_for(alg).expect("mldsa keypair");
        let cert = params.self_signed(&key).expect("mldsa self-signed");
        certified_key_from_pem_strs(&cert.pem(), &key.serialize_pem()).expect("certified key")
    }

    fn make_ecdsa_p256_cert(san: &str) -> Arc<CertifiedKey> {
        let mut params = rcgen::CertificateParams::new(vec![san.to_owned()]).expect("params");
        params.key_usages = vec![rcgen::KeyUsagePurpose::DigitalSignature];
        params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ServerAuth];
        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).expect("p256 key");
        let cert = params.self_signed(&key).expect("p256 self-signed");
        certified_key_from_pem_strs(&cert.pem(), &key.serialize_pem()).expect("certified key")
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn dual_cert_slot_selection_and_strict_precedence() {
        let ecdsa_exact = make_ecdsa_p256_cert("api.example.com");
        let mldsa65_exact = make_mldsa_cert("api.example.com", &rcgen::PKCS_ML_DSA_65);
        let mldsa87_exact = make_mldsa_cert("api.example.com", &rcgen::PKCS_ML_DSA_87);
        let mldsa44_exact = make_mldsa_cert("api.example.com", &rcgen::PKCS_ML_DSA_44);

        let ecdsa_wc = make_ecdsa_p256_cert("*.example.com");
        let mldsa65_wc = make_mldsa_cert("*.example.com", &rcgen::PKCS_ML_DSA_65);

        let ecdsa_ip = make_ecdsa_p256_cert("127.0.0.1");
        let mldsa65_ip = make_mldsa_cert("127.0.0.1", &rcgen::PKCS_ML_DSA_65);

        let ecdsa_fb = make_ecdsa_p256_cert("fallback.local");
        let mldsa65_fb = make_mldsa_cert("fallback.local", &rcgen::PKCS_ML_DSA_65);

        let pq_only_exact = make_mldsa_cert("pq-only.example.com", &rcgen::PKCS_ML_DSA_65);
        let pq_only_ip = make_mldsa_cert("127.0.0.2", &rcgen::PKCS_ML_DSA_65);

        let mut table = CertRoutingTable::new()
            .with_fallback_certs([Arc::clone(&ecdsa_fb), Arc::clone(&mldsa65_fb)])
            .expect("valid test identity");
        table
            .insert_subject("api.example.com", Arc::clone(&ecdsa_exact))
            .expect("valid test identity");
        table
            .insert_subject("api.example.com", Arc::clone(&mldsa44_exact))
            .expect("valid test identity");
        table
            .insert_subject("api.example.com", Arc::clone(&mldsa65_exact))
            .expect("valid test identity");
        table
            .insert_subject("api.example.com", Arc::clone(&mldsa87_exact))
            .expect("valid test identity");
        table
            .insert_subject("*.example.com", Arc::clone(&ecdsa_wc))
            .expect("valid test identity");
        table
            .insert_subject("*.example.com", Arc::clone(&mldsa65_wc))
            .expect("valid test identity");
        table
            .insert_subject("127.0.0.1", Arc::clone(&ecdsa_ip))
            .expect("valid test identity");
        table
            .insert_subject("127.0.0.1", Arc::clone(&mldsa65_ip))
            .expect("valid test identity");
        table
            .insert_subject("pq-only.example.com", Arc::clone(&pq_only_exact))
            .expect("valid test identity");
        table
            .insert_subject("127.0.0.2", Arc::clone(&pq_only_ip))
            .expect("valid test identity");

        let router = SniCertRouter::with_table(table);

        // 1. PQC preference order inside Exact slot: ML_DSA_87 > ML_DSA_65 > ML_DSA_44 > Classical
        assert!(Arc::ptr_eq(
            &router
                .resolve_host_for_schemes(
                    "api.example.com",
                    &[
                        SignatureScheme::ECDSA_NISTP256_SHA256,
                        SignatureScheme::ML_DSA_44,
                        SignatureScheme::ML_DSA_65,
                        SignatureScheme::ML_DSA_87,
                    ],
                )
                .expect("ml-dsa-87 preferred"),
            &mldsa87_exact
        ));
        assert!(Arc::ptr_eq(
            &router
                .resolve_host_for_schemes(
                    "api.example.com",
                    &[
                        SignatureScheme::ECDSA_NISTP256_SHA256,
                        SignatureScheme::ML_DSA_65,
                    ],
                )
                .expect("ml-dsa-65 preferred over ecdsa"),
            &mldsa65_exact
        ));
        assert!(Arc::ptr_eq(
            &router
                .resolve_host_for_schemes(
                    "api.example.com",
                    &[SignatureScheme::ECDSA_NISTP256_SHA256]
                )
                .expect("classical fallback inside slot"),
            &ecdsa_exact
        ));

        // 2. Wildcard, IP, and Fallback dual-cert selection
        assert!(Arc::ptr_eq(
            &router
                .resolve_host_for_schemes(
                    "sub.example.com",
                    &[
                        SignatureScheme::ML_DSA_65,
                        SignatureScheme::ECDSA_NISTP256_SHA256,
                    ],
                )
                .expect("wildcard ml-dsa-65"),
            &mldsa65_wc
        ));
        assert!(Arc::ptr_eq(
            &router
                .resolve_host_for_schemes(
                    "sub.example.com",
                    &[SignatureScheme::ECDSA_NISTP256_SHA256]
                )
                .expect("wildcard ecdsa"),
            &ecdsa_wc
        ));
        assert!(Arc::ptr_eq(
            &router
                .resolve_with_local_ip_and_schemes(
                    None,
                    Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
                    &[
                        SignatureScheme::ML_DSA_65,
                        SignatureScheme::ECDSA_NISTP256_SHA256,
                    ],
                )
                .expect("ip ml-dsa-65"),
            &mldsa65_ip
        ));
        assert!(Arc::ptr_eq(
            &router
                .resolve_with_local_ip_and_schemes(
                    None,
                    Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
                    &[SignatureScheme::ECDSA_NISTP256_SHA256],
                )
                .expect("ip ecdsa"),
            &ecdsa_ip
        ));
        assert!(Arc::ptr_eq(
            &router
                .resolve_with_local_ip_and_schemes(
                    None,
                    None,
                    &[
                        SignatureScheme::ML_DSA_65,
                        SignatureScheme::ECDSA_NISTP256_SHA256,
                    ],
                )
                .expect("fallback ml-dsa-65"),
            &mldsa65_fb
        ));
        assert!(Arc::ptr_eq(
            &router
                .resolve_with_local_ip_and_schemes(
                    None,
                    None,
                    &[SignatureScheme::ECDSA_NISTP256_SHA256],
                )
                .expect("fallback ecdsa"),
            &ecdsa_fb
        ));

        // 3. Strict slot precedence: incompatible offered schemes MUST return None (no cross-slot leak)
        assert!(
            router
                .resolve_host_for_schemes(
                    "pq-only.example.com",
                    &[SignatureScheme::ECDSA_NISTP256_SHA256],
                )
                .is_none(),
            "exact PQ-only slot must NOT leak to *.example.com or fallback ECDSA"
        );
        assert!(
            router
                .resolve_with_local_ip_and_schemes(
                    None,
                    Some(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2))),
                    &[SignatureScheme::ECDSA_NISTP256_SHA256],
                )
                .is_none(),
            "IP PQ-only slot must NOT leak to fallback ECDSA"
        );
        assert!(
            router
                .resolve_host_for_schemes("api.example.com", &[SignatureScheme::RSA_PSS_SHA256])
                .is_none(),
            "unsupported scheme must return None"
        );

        // 4. Same-family replacement keeps sibling PQ/Classical families intact
        let replacement_ecdsa = make_ecdsa_p256_cert("api.example.com");
        let mut table2 = CertRoutingTable::new();
        table2
            .insert_subject("api.example.com", Arc::clone(&ecdsa_exact))
            .expect("valid test identity");
        table2
            .insert_subject("api.example.com", Arc::clone(&mldsa65_exact))
            .expect("valid test identity");
        table2
            .insert_subject("api.example.com", Arc::clone(&replacement_ecdsa))
            .expect("valid test identity");
        assert!(Arc::ptr_eq(
            &table2
                .resolve_host_for_schemes(
                    "api.example.com",
                    &[SignatureScheme::ECDSA_NISTP256_SHA256]
                )
                .expect("replacement ecdsa"),
            &replacement_ecdsa
        ));
        assert!(Arc::ptr_eq(
            &table2
                .resolve_host_for_schemes("api.example.com", &[SignatureScheme::ML_DSA_65])
                .expect("ml-dsa-65 retained"),
            &mldsa65_exact
        ));
    }

    #[test]
    fn from_bundles_coexists_mldsa_and_classical_for_same_subject() {
        let mut params =
            rcgen::CertificateParams::new(vec!["dual.example.com".to_owned()]).unwrap();
        params.key_usages = vec![rcgen::KeyUsagePurpose::DigitalSignature];
        params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ServerAuth];
        let pq_key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ML_DSA_65).unwrap();
        let pq_cert = params.self_signed(&pq_key).unwrap();

        let mut ec_params =
            rcgen::CertificateParams::new(vec!["dual.example.com".to_owned()]).unwrap();
        ec_params.key_usages = vec![rcgen::KeyUsagePurpose::DigitalSignature];
        ec_params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ServerAuth];
        let ec_key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let ec_cert = ec_params.self_signed(&ec_key).unwrap();

        let bundles = vec![
            EdgeCertificateBundle {
                delivery: None,
                id: nozdormu_proto::CertId::new("c-pq"),
                tenant_id: nozdormu_proto::TenantId::new("t1"),
                subjects: vec!["dual.example.com".to_owned()],
                chain_pem: pq_cert.pem(),
                key_pem: nozdormu_proto::SecretText::new(pq_key.serialize_pem()),
                not_after_unix: 2_000_000_000,
                source: nozdormu_proto::CertSource::Custom,
            },
            EdgeCertificateBundle {
                delivery: None,
                id: nozdormu_proto::CertId::new("c-ec"),
                tenant_id: nozdormu_proto::TenantId::new("t1"),
                subjects: vec!["dual.example.com".to_owned()],
                chain_pem: ec_cert.pem(),
                key_pem: nozdormu_proto::SecretText::new(ec_key.serialize_pem()),
                not_after_unix: 2_000_000_000,
                source: nozdormu_proto::CertSource::Custom,
            },
        ];

        let table = CertRoutingTable::from_bundles(&bundles, None).expect("from_bundles");
        let pq_selected = table
            .resolve_host_for_schemes("dual.example.com", &[SignatureScheme::ML_DSA_65])
            .expect("pq cert");
        let ec_selected = table
            .resolve_host_for_schemes(
                "dual.example.com",
                &[SignatureScheme::ECDSA_NISTP256_SHA256],
            )
            .expect("ec cert");
        assert!(!Arc::ptr_eq(&pq_selected, &ec_selected));
        assert!(
            pq_selected
                .key
                .choose_scheme(&[SignatureScheme::ML_DSA_65])
                .is_some()
        );
        assert!(
            ec_selected
                .key
                .choose_scheme(&[SignatureScheme::ECDSA_NISTP256_SHA256])
                .is_some()
        );
    }

    #[test]
    fn wildcard_star_subject_registers_as_fallback_for_any_sni_and_ip() {
        let mut params = rcgen::CertificateParams::new(vec!["nozdormu.local".to_owned()]).unwrap();
        params.key_usages = vec![rcgen::KeyUsagePurpose::DigitalSignature];
        params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ServerAuth];
        let ec_key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let ec_cert = params.self_signed(&ec_key).unwrap();
        let ck = crate::pem::certified_key_from_pem(
            &ec_cert.pem(),
            &nozdormu_proto::SecretText::new(ec_key.serialize_pem()),
        )
        .unwrap();

        let mut table = CertRoutingTable::new();
        table
            .insert_subject("*", Arc::clone(&ck))
            .expect("valid test identity");

        assert!(Arc::ptr_eq(
            &table
                .resolve_host("smoke.nozdormu.local")
                .expect("sni fallback"),
            &ck
        ));
        assert!(Arc::ptr_eq(
            &table
                .resolve_ip("192.0.2.51".parse().unwrap())
                .expect("ip fallback"),
            &ck
        ));
    }
}
