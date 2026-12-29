use crate::{CertificateLifecycle, StoreError, certificates::Change, types::CtrlDeltaOp};
use nozdormu_proto::{
    CertId, CertificateBundleDto, EdgeOriginMtls, EdgeUpstreamPoolConfig, HealthCheckConfig,
    LbPolicy, SealedBlob, SecretText, SiteConfig, TenantId, UpstreamEndpoint, UpstreamPoolId,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use zilliax::{Algorithm, Challenge, Identity, Plan, Profile, Slot, Source, hosted::Intent};

#[doc = "Control-plane representation of an upstream pool."]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpstreamPoolConfig {
    #[doc = "Unique upstream pool identifier."]
    pub id: UpstreamPoolId,
    #[doc = "Owning tenant identifier."]
    #[serde(default)]
    pub tenant_id: TenantId,
    #[doc = "Upstream backend endpoints."]
    pub endpoints: Vec<UpstreamEndpoint>,
    #[doc = "Load-balancing algorithm."]
    pub lb_policy: LbPolicy,
    #[doc = "Active health check configuration."]
    pub health_check: HealthCheckConfig,
    #[doc = "Optional SNI override sent during origin TLS handshakes."]
    pub origin_sni: Option<String>,
    #[doc = "Optional origin client mTLS credentials (key sealed at rest)."]
    pub origin_mtls: Option<EncryptedOriginMtls>,
    #[doc = "When `true`, restrict outbound origin TLS handshakes strictly to post-quantum key exchange."]
    #[serde(default)]
    pub pqc_strict: bool,
}

#[doc = "Origin authentication policy with tenant- and pool-bound private material."]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged, deny_unknown_fields)]
pub enum EncryptedOriginMtls {
    #[doc = "Controller-issued client identity for one tenant and pool."]
    Managed {
        #[doc = "Stable binding id in the certificate lifecycle store."]
        managed: CertId,
        #[doc = "Serving projection derived during the lifecycle commit."]
        client: Option<Box<CertificateBundleDto>>,
        #[doc = "Server trust roots."]
        ca_pem: Option<String>,
    },
    #[doc = "A client identity replaced by its external owner."]
    External {
        #[doc = "Client certificate chain."]
        client_cert_pem: String,
        #[doc = "Private key sealed under the upstream AAD."]
        encrypted_client_key: SealedBlob,
        #[doc = "Trust roots used to verify the origin server."]
        ca_pem: Option<String>,
    },
    #[doc = "Trust a private origin CA without client authentication."]
    ServerAuth {
        #[doc = "Server trust roots."]
        ca_pem: String,
    },
}

impl EncryptedOriginMtls {
    #[doc = "Return the client chain and sealed key for the current deployment."]
    #[must_use]
    pub fn client(&self) -> Option<(&str, &SealedBlob)> {
        match self {
            Self::External {
                client_cert_pem,
                encrypted_client_key,
                ..
            } => Some((client_cert_pem, encrypted_client_key)),
            Self::Managed { client, .. } => client
                .as_ref()
                .map(|cert| (cert.chain_pem.as_str(), &cert.encrypted_key)),
            Self::ServerAuth { .. } => None,
        }
    }

    #[doc = "Additional roots presented to the origin verifier."]
    #[must_use]
    pub fn ca_pem(&self) -> Option<&str> {
        match self {
            Self::Managed { ca_pem, .. } | Self::External { ca_pem, .. } => ca_pem.as_deref(),
            Self::ServerAuth { ca_pem } => Some(ca_pem),
        }
    }
}

impl CertificateLifecycle {
    pub(crate) const ORIGIN: &'static str = "origin";

    #[doc = "Return the bound pool only for an outgoing client identity."]
    #[must_use]
    pub fn origin_pool(&self) -> Option<UpstreamPoolId> {
        let slot = &self.state.intent.plan.slot;
        (slot.domain == Self::ORIGIN).then(|| UpstreamPoolId::from(slot.name.as_str()))
    }

    pub(crate) fn origin_intent(
        tenant: &TenantId,
        pool: &UpstreamPoolId,
        targets: BTreeSet<String>,
    ) -> Result<Intent, StoreError> {
        let invalid = |error: zilliax::Error| StoreError::InvalidInput(error.to_string());
        let slot = Slot::new(tenant.as_str(), Self::ORIGIN, pool.as_str()).map_err(invalid)?;
        let identity = Identity::new(Profile::Client)
            .with_uri(CertId::origin_uri(tenant, pool))
            .map_err(invalid)?;
        Intent::new(
            Plan {
                slot,
                identity,
                source: Source::Private,
                targets,
            },
            Challenge::Auto,
            Algorithm::P256,
        )
        .map_err(invalid)
    }
}

impl UpstreamPoolConfig {
    #[doc = "Identifier for the managed origin client, including before first issuance."]
    #[must_use]
    pub fn managed_origin(&self) -> Option<&CertId> {
        match &self.origin_mtls {
            Some(EncryptedOriginMtls::Managed { managed, .. }) => Some(managed),
            _ => None,
        }
    }

    pub(crate) fn bind_origin(&mut self, record: &CertificateLifecycle) -> Result<(), StoreError> {
        let Some(EncryptedOriginMtls::Managed {
            managed, client, ..
        }) = &mut self.origin_mtls
        else {
            return Err(StoreError::Conflict);
        };
        if record.origin_pool().as_ref() != Some(&self.id)
            || record.tenant() != self.tenant_id
            || *managed != record.id()
        {
            return Err(StoreError::Conflict);
        }
        for receipt in record.state.observations.values() {
            let peer = receipt
                .listener
                .parse::<std::net::SocketAddr>()
                .map_err(|_| StoreError::Conflict)?;
            let offered =
                self.endpoints
                    .iter()
                    .any(|ep| match ep.addr.parse::<std::net::SocketAddr>() {
                        Ok(addr) => addr == peer,
                        Err(_) => {
                            ep.addr
                                .rsplit_once(':')
                                .and_then(|(_, port)| port.parse::<u16>().ok())
                                == Some(peer.port())
                        }
                    });
            if !offered {
                return Err(StoreError::Conflict);
            }
        }
        *client = record.bundle().map(Box::new);
        Ok(())
    }

    pub(crate) fn project<E>(
        &self,
        key: impl FnOnce(&SealedBlob) -> Result<SecretText, E>,
    ) -> Result<Option<EdgeUpstreamPoolConfig>, E> {
        let origin_mtls = match &self.origin_mtls {
            Some(EncryptedOriginMtls::ServerAuth { ca_pem }) => {
                Some(EdgeOriginMtls::ServerAuth(ca_pem.clone()))
            }
            Some(EncryptedOriginMtls::External {
                client_cert_pem,
                encrypted_client_key,
                ca_pem,
            }) => Some(EdgeOriginMtls::Mutual {
                client_cert_pem: client_cert_pem.clone(),
                client_key_pem: key(encrypted_client_key)?,
                ca_pem: ca_pem.clone(),
            }),
            Some(EncryptedOriginMtls::Managed { client, ca_pem, .. }) => {
                let Some(cert) = client else {
                    return Ok(None);
                };
                Some(EdgeOriginMtls::Managed {
                    certificate: Box::new(crate::store::edge_certificate(
                        cert,
                        key(&cert.encrypted_key)?,
                    )),
                    ca_pem: ca_pem.clone(),
                })
            }
            None => None,
        };
        Ok(Some(EdgeUpstreamPoolConfig {
            id: self.id.clone(),
            endpoints: self.endpoints.clone(),
            lb_policy: self.lb_policy,
            health_check: self.health_check.clone(),
            origin_sni: self.origin_sni.clone(),
            origin_mtls,
            pqc_strict: self.pqc_strict,
        }))
    }
}

impl Change {
    pub(crate) fn for_pool(
        previous: Option<&UpstreamPoolConfig>,
        next: Option<&UpstreamPoolConfig>,
    ) -> Option<(CertId, Self)> {
        let binding = next
            .and_then(UpstreamPoolConfig::managed_origin)
            .or_else(|| previous.and_then(UpstreamPoolConfig::managed_origin))?;
        let redeploy = previous.zip(next).is_some_and(|(old, new)| {
            old.origin_sni != new.origin_sni
                || old.pqc_strict != new.pqc_strict
                || old.endpoints != new.endpoints
                || old
                    .origin_mtls
                    .as_ref()
                    .and_then(EncryptedOriginMtls::ca_pem)
                    != new
                        .origin_mtls
                        .as_ref()
                        .and_then(EncryptedOriginMtls::ca_pem)
        });
        Some((
            binding.clone(),
            Self::Pool {
                next: next.cloned().map(Box::new),
                redeploy,
            },
        ))
    }

    pub(crate) fn origin_write(&self) -> Option<UpstreamPoolId> {
        match self {
            Self::Save(record, _) => record.origin_pool(),
            _ => None,
        }
    }
}

impl CertificateLifecycle {
    pub(crate) fn edit_pool(
        prior: Option<&Self>,
        next: Option<Box<UpstreamPoolConfig>>,
        redeploy: bool,
    ) -> Result<(Self, CtrlDeltaOp), StoreError> {
        let mut pool = match next {
            Some(pool) if pool.managed_origin().is_some() => pool,
            replacement => {
                let mut record = prior.cloned().ok_or(StoreError::Conflict)?;
                let pool = record.origin_pool().ok_or(StoreError::Conflict)?;
                record.state.withdraw();
                let event = replacement.map_or(
                    CtrlDeltaOp::DeleteUpstream(pool),
                    CtrlDeltaOp::UpsertUpstream,
                );
                return Ok((record, event));
            }
        };
        let intent = || Self::origin_intent(&pool.tenant_id, &pool.id, BTreeSet::new());
        let mut record = match prior {
            Some(old) => old.clone(),
            None => Self::new(intent()?),
        };
        if record.state.withdrawn {
            record
                .state
                .reconcile(intent()?)
                .map_err(|_| StoreError::Conflict)?;
        } else if redeploy && record.state.serving().is_some() {
            record
                .state
                .redeploy()
                .map_err(|_| StoreError::RevisionOverflow)?;
        }
        pool.bind_origin(&record)?;
        Ok((record, CtrlDeltaOp::UpsertUpstream(pool)))
    }
}

pub(crate) fn upstream_id(
    previous: Option<&UpstreamPoolConfig>,
    next: Option<&UpstreamPoolConfig>,
) -> Result<UpstreamPoolId, StoreError> {
    if let (Some(old), Some(new)) = (previous, next)
        && (old.id != new.id || old.tenant_id != new.tenant_id)
    {
        return Err(StoreError::Conflict);
    }
    if let Some(pool) = next
        && pool.managed_origin().is_some()
        && pool.endpoints.iter().any(|ep| !ep.tls)
    {
        return Err(StoreError::InvalidInput(
            "managed client authentication requires TLS".into(),
        ));
    }
    let pool = next.or(previous).ok_or(StoreError::Conflict)?;
    Ok(pool.id.clone())
}

pub(crate) fn site_pools(site: &SiteConfig) -> std::collections::BTreeSet<&UpstreamPoolId> {
    std::iter::once(&site.upstream_pool)
        .chain(site.origin_shield.as_ref())
        .collect()
}
