use super::{ClusterCa, PkiError};
use nozdormu_ctrl_store::{
    AuthorityScope, SealedIdentity, SecretAad, ServiceCredential, StoreError,
};
use nozdormu_proto::SecretText;
use rustls::{crypto::CryptoProvider, sign::CertifiedKey};
use std::sync::Arc;
use time::OffsetDateTime;
use zeroize::Zeroizing;
use zilliax::{Bundle, Chain, Identity, Trust, fingerprint};

#[doc = "Independent control-plane TLS scopes."]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Service {
    #[doc = "Node registration over server-authenticated HTTPS."]
    Enrollment,
    #[doc = "Mutually authenticated control streams."]
    WatchHub,
    #[doc = "Administration API."]
    Api,
    #[doc = "Authoritative DNS over TLS and HTTPS."]
    Resolver,
}

#[doc = "Public server chain and its protected private key."]
#[derive(Clone, PartialEq, Eq)]
pub struct ServerIdentity {
    #[doc = "PEM leaf and intermediates in serving order."]
    pub cert_chain_pem: String,
    #[doc = "TLS signing key."]
    pub key_pem: SecretText,
}

impl std::fmt::Debug for ServerIdentity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ServerIdentity")
            .field("chain_bytes", &self.cert_chain_pem.len())
            .finish_non_exhaustive()
    }
}

impl ServerIdentity {
    #[doc = "Load an externally provisioned certificate pair for validation before serving."]
    pub fn from_pem(chain: impl Into<String>, key_pem: SecretText) -> Self {
        Self {
            cert_chain_pem: chain.into(),
            key_pem,
        }
    }

    #[doc = "Verify leaf usage, time, SANs and the key pair with the listener provider."]
    #[doc = "# Errors"]
    #[doc = "Rejects invalid, expired or mismatched server material."]
    pub fn certified_key(&self, provider: &CryptoProvider) -> Result<Arc<CertifiedKey>, PkiError> {
        let chain = Chain::from_pem(self.cert_chain_pem.clone())?;
        chain.server_names(OffsetDateTime::now_utc())?;
        Ok(Arc::new(
            chain.certified_key(self.key_pem.expose_secret(), provider)?,
        ))
    }
}

impl ClusterCa {
    #[doc = "Load or issue a sealed private service identity with a canonical SAN set."]
    #[doc = "# Errors"]
    #[doc = "Fails on a stale signer, invalid key, unavailable storage or inadmissible SANs."]
    pub async fn service(
        &self,
        service: Service,
        names: impl IntoIterator<Item = impl AsRef<str>>,
    ) -> Result<ServerIdentity, PkiError> {
        let mut identity = Identity::server(names)?;
        identity.common_name = Some(
            match service {
                Service::Enrollment => "nozdormu-enrollment",
                Service::WatchHub => "nozdormu-watchhub",
                Service::Api => "nozdormu-api",
                Service::Resolver => "nozdormu-resolver",
            }
            .into(),
        );
        identity.algorithm = self.config.hub_cert_algorithm.into();
        identity.lifetime_seconds = self.config.leaf_validity_days.max(1).saturating_mul(86400);
        let slot = fingerprint(&serde_json::to_vec(&identity).map_err(StoreError::from)?);
        let root = fingerprint(self.issuer.root_pem().as_bytes());
        let aad = SecretAad::new(&root, "service", &slot);
        loop {
            let state = self
                .store
                .get_authority(AuthorityScope::Cluster)
                .await?
                .ok_or(StoreError::Conflict)?;
            let active = &state.current;
            if active.ca_cert_pem != self.issuer.root_pem()
                || active
                    .issuer
                    .as_ref()
                    .is_none_or(|i| i.certificate_pem != self.issuer.certificate_pem())
            {
                return Err(StoreError::Conflict.into());
            }
            let now = OffsetDateTime::now_utc();
            if let Some(saved) = active
                .services
                .get(&slot)
                .filter(|s| s.renew_at > now.unix_timestamp())
            {
                let key = self.cipher.open_text(aad, &saved.identity.key)?;
                let bundle = Bundle::from_pem(
                    Chain::from_pem(saved.identity.certificate_pem.clone())?,
                    Zeroizing::new(key.expose_secret().to_owned()),
                )?;
                bundle.verify(&identity, &Trust::from_pem(&active.ca_cert_pem)?, now)?;
                return Ok(ServerIdentity::from_pem(bundle.chain.pem(), key));
            }
            let bundle = self.issuer.issue(&identity, now)?;
            let renew_at = bundle
                .chain
                .info()?
                .renewal_deadline(now.unix_timestamp())?;
            let issued =
                ServerIdentity::from_pem(bundle.chain.pem(), SecretText::new(bundle.key_pem()));
            let credential = ServiceCredential {
                identity: SealedIdentity {
                    certificate_pem: issued.cert_chain_pem.clone(),
                    key: self.cipher.seal_text(aad, &issued.key_pem)?,
                },
                renew_at,
            };
            let mut next = state.clone();
            next.current
                .services
                .retain(|_, v| v.renew_at > now.unix_timestamp());
            next.current.services.insert(slot.clone(), credential);
            match self
                .store
                .exchange_authority(AuthorityScope::Cluster, Some(state), next)
                .await
            {
                Ok(()) => return Ok(issued),
                Err(StoreError::Conflict) => {}
                Err(error) => return Err(error.into()),
            }
        }
    }
}
