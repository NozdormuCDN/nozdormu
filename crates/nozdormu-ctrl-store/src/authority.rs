use crate::{
    AuthorityScope, ClusterCaState, EnvelopeCipher, SealedIdentity, SecretAad, StoreError,
    now_unix_ms,
};
use nozdormu_proto::SecretText;
use zilliax::{Authority, Issuer, fingerprint};

impl AuthorityScope {
    #[doc = "Associated data for the offline root at this scope."]
    #[must_use]
    pub fn root_aad(&self) -> SecretAad<'_> {
        match self {
            Self::Cluster => SecretAad::cluster_ca(),
            Self::Sites(tenant) => SecretAad::new(tenant.as_str(), "sites_ca", "root"),
            Self::Origins(tenant) => SecretAad::new(tenant.as_str(), "origins_ca", "root"),
        }
    }

    #[doc = "Protect a newly generated authority for a conditional store write."]
    #[doc = "# Errors"]
    #[doc = "Returns an envelope encryption failure."]
    pub fn seal_authority(
        &self,
        authority: &Authority,
        cipher: &EnvelopeCipher,
    ) -> Result<ClusterCaState, StoreError> {
        Ok(ClusterCaState {
            ca_cert_pem: authority.root_pem().to_owned(),
            encrypted_ca_key: cipher.seal(self.root_aad(), authority.root_key_pem().as_bytes())?,
            created_at_ms: now_unix_ms(),
            services: std::collections::BTreeMap::new(),
            issuer: Some(self.seal_issuer(&authority.issuer, cipher)?),
        })
    }

    #[doc = "Bind the delegated key to its root and trust domain."]
    #[doc = "# Errors"]
    #[doc = "Returns an envelope encryption failure."]
    pub fn seal_issuer(
        &self,
        issuer: &Issuer,
        cipher: &EnvelopeCipher,
    ) -> Result<SealedIdentity, StoreError> {
        Ok(SealedIdentity {
            certificate_pem: issuer.certificate_pem().to_owned(),
            key: cipher.seal(
                SecretAad::new(
                    &self.key(),
                    "issuer",
                    &fingerprint(issuer.root_pem().as_bytes()),
                ),
                issuer.key_pem().as_bytes(),
            )?,
        })
    }

    #[doc = "Recover the delegated key for a verified generation."]
    #[doc = "# Errors"]
    #[doc = "Rejects missing, corrupt or incorrectly scoped keys."]
    pub fn open_issuer(
        &self,
        state: &ClusterCaState,
        cipher: &EnvelopeCipher,
    ) -> Result<SecretText, StoreError> {
        let issuer = state.issuer.as_ref().ok_or(StoreError::Conflict)?;
        cipher.open_text(
            SecretAad::new(
                &self.key(),
                "issuer",
                &fingerprint(state.ca_cert_pem.as_bytes()),
            ),
            &issuer.key,
        )
    }
}

impl ClusterCaState {
    #[doc = "Fence a signing operation against the authority read in the same transaction."]
    #[doc = "# Errors"]
    #[doc = "Returns a conflict for an inactive or superseded signer."]
    pub fn check_issuer(&self, issuer: &Issuer) -> Result<(), StoreError> {
        if self.ca_cert_pem != issuer.root_pem()
            || self
                .issuer
                .as_ref()
                .is_none_or(|i| i.certificate_pem != issuer.certificate_pem())
        {
            return Err(StoreError::Conflict);
        }
        Ok(())
    }
}
