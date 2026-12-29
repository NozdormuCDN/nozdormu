use std::net::SocketAddr;
use std::str::FromStr;

use hickory_resolver::config::{ConnectionConfig, NameServerConfig, ResolverConfig};
use hickory_resolver::net::runtime::TokioRuntimeProvider;
use hickory_resolver::proto::rr::{Name, RData, RecordType};
use hickory_resolver::{Resolver, TokioResolver};
use lers::{dns::DnsError, proto::Fqdn};
use nozdormu_ctrl_store::CtrlStore;
use nozdormu_dns_wire::{
    DnsName,
    name::{normalize_record_owner, parse_zone_target},
};
use nozdormu_proto::{DnsRecordData, TenantId};

#[doc = "One-hop CNAME lookups for externally delegated DNS validation."]
pub struct ZoneLocator(TokioResolver);

impl std::fmt::Debug for ZoneLocator {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ZoneLocator").finish_non_exhaustive()
    }
}

impl ZoneLocator {
    #[doc = "Use the system recursive nameservers."]
    #[doc = "# Errors"]
    #[doc = "Returns an error for an invalid resolver configuration."]
    pub fn from_system_config() -> Result<Self, DnsError> {
        TokioResolver::builder_tokio()
            .and_then(hickory_resolver::ResolverBuilder::build)
            .map(Self)
            .map_err(|err| DnsError::Resolve {
                name: "system".into(),
                message: err.to_string(),
            })
    }

    #[doc = "Select explicit recursive nameservers."]
    #[doc = "# Errors"]
    #[doc = "Returns an error for an invalid resolver configuration."]
    pub fn with_nameservers(addresses: &[SocketAddr]) -> Result<Self, DnsError> {
        let servers = addresses
            .iter()
            .map(|addr| {
                let mut connections = vec![ConnectionConfig::udp(), ConnectionConfig::tcp()];
                for connection in &mut connections {
                    connection.port = addr.port();
                }
                NameServerConfig::new(addr.ip(), true, connections)
            })
            .collect();
        Resolver::builder_with_config(
            ResolverConfig::from_name_servers(servers),
            TokioRuntimeProvider::default(),
        )
        .build()
        .map(Self)
        .map_err(|e| DnsError::Resolve {
            name: "custom".into(),
            message: e.to_string(),
        })
    }

    async fn cname(&self, owner: &Fqdn) -> Result<Option<Fqdn>, DnsError> {
        let invalid = |message| DnsError::Resolve {
            name: owner.to_string(),
            message,
        };
        let name = Name::from_ascii(owner.as_str()).map_err(|e| invalid(e.to_string()))?;
        let lookup = match self.0.lookup(name.clone(), RecordType::CNAME).await {
            Ok(result) => result,
            Err(err) if err.is_no_records_found() => return Ok(None),
            Err(err) => return Err(invalid(err.to_string())),
        };
        for answer in lookup.answers() {
            if answer.name == name
                && let RData::CNAME(target) = &answer.data
            {
                return Ok(Some(Fqdn::try_new(&target.0.to_ascii())?));
            }
        }
        Ok(None)
    }
}

pub(crate) async fn target(
    store: &dyn CtrlStore,
    tenant: &TenantId,
    initial: &Fqdn,
    locator: Option<&ZoneLocator>,
) -> Result<Fqdn, DnsError> {
    let invalid = |message| DnsError::Resolve {
        name: initial.to_string(),
        message,
    };
    let zones = store
        .list_dns_zones(None)
        .await
        .map_err(|e| invalid(e.to_string()))?;
    let mut current = initial.clone();
    let mut visited = std::collections::HashSet::new();
    for _ in 0..16 {
        if !visited.insert(current.clone()) {
            return Err(invalid("CNAME loop".into()));
        }
        let fqdn = current.without_trailing_dot().to_ascii_lowercase();
        let zone = zones
            .iter()
            .filter_map(|zone| {
                let origin = zone.canonical_origin();
                (origin == "." || origin == fqdn || fqdn.ends_with(&format!(".{origin}")))
                    .then_some((zone, origin))
            })
            .max_by_key(|(_, origin)| origin.len());
        if let Some((zone, origin)) = zone {
            if !zone.enabled || &zone.tenant_id != tenant {
                return Err(invalid(
                    "DNS delegation outside the authorized tenant".into(),
                ));
            }
            let origin = DnsName::from_str(&origin).map_err(|e| invalid(e.to_string()))?;
            let records = store
                .list_dns_records(Some(&zone.id), Some(tenant))
                .await
                .map_err(|e| invalid(e.to_string()))?;
            let mut cname = None;
            for record in records.into_iter().filter(|r| r.enabled) {
                if let DnsRecordData::CNAME(target) = record.data
                    && normalize_record_owner(&record.name, &origin)
                        .map_err(invalid)?
                        .to_zone_origin_string()
                        == fqdn
                {
                    let next = parse_zone_target(&target, &origin).map_err(invalid)?;
                    if cname.replace(Fqdn::try_new(&next.to_string())?).is_some() {
                        return Err(invalid("ambiguous CNAME".into()));
                    }
                }
            }
            if let Some(next) = cname {
                current = next;
                continue;
            }
            return Ok(current);
        }
        let Some(resolver) = locator else {
            return Err(invalid(
                "no authorized DNS zone or delegation resolver".into(),
            ));
        };
        current = resolver
            .cname(&current)
            .await?
            .ok_or_else(|| invalid("delegation outside managed DNS".into()))?;
    }
    Err(invalid("CNAME hop limit".into()))
}
