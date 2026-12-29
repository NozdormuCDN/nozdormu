use crate::StoreError;
use nozdormu_proto::{
    EdgeOriginMtls, EdgeUpstreamPoolConfig, HealthCheckConfig, LbPolicy, SealedBlob, SecretText,
    SiteConfig, TenantId, UpstreamEndpoint, UpstreamPoolId,
};
use serde::{Deserialize, Serialize};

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
            Self::ServerAuth { .. } => None,
        }
    }

    #[doc = "Additional roots presented to the origin verifier."]
    #[must_use]
    pub fn ca_pem(&self) -> Option<&str> {
        match self {
            Self::External { ca_pem, .. } => ca_pem.as_deref(),
            Self::ServerAuth { ca_pem } => Some(ca_pem),
        }
    }
}

impl UpstreamPoolConfig {
    pub(crate) fn project<E>(
        &self,
        key: impl FnOnce(&SealedBlob) -> Result<SecretText, E>,
    ) -> Result<EdgeUpstreamPoolConfig, E> {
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
            None => None,
        };
        Ok(EdgeUpstreamPoolConfig {
            id: self.id.clone(),
            endpoints: self.endpoints.clone(),
            lb_policy: self.lb_policy,
            health_check: self.health_check.clone(),
            origin_sni: self.origin_sni.clone(),
            origin_mtls,
            pqc_strict: self.pqc_strict,
        })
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
    let pool = next.or(previous).ok_or(StoreError::Conflict)?;
    Ok(pool.id.clone())
}

pub(crate) fn site_pools(site: &SiteConfig) -> std::collections::BTreeSet<&UpstreamPoolId> {
    std::iter::once(&site.upstream_pool)
        .chain(site.origin_shield.as_ref())
        .collect()
}
