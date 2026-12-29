use nozdormu_ctrl_store::{
    AuthorityScope, AuthorityState, ClusterCaState, CtrlStore, EnvelopeCipher, StoreError,
    TrustOverlap,
};
use nozdormu_proto::TenantId;
use time::{Duration, OffsetDateTime};
use zilliax::{Algorithm, Authority, Issuer, Trust, fingerprint};

use super::{ClusterCa, ClusterCaConfig, PkiError};

fn generate(
    scope: &AuthorityScope,
    cipher: &EnvelopeCipher,
    cfg: &ClusterCaConfig,
) -> Result<ClusterCaState, PkiError> {
    let (label, algorithm) = match scope {
        AuthorityScope::Cluster => (cfg.ca_common_name.as_str(), cfg.ca_algorithm.into()),
        AuthorityScope::Sites(_) => ("Nozdormu private sites", Algorithm::P256),
        AuthorityScope::Origins(_) => ("Nozdormu origin clients", Algorithm::P256),
    };
    let authority = Authority::generate_with_lifetime(
        label,
        algorithm,
        OffsetDateTime::now_utc(),
        Duration::days(i64::from(cfg.ca_validity_days)),
    )?;
    Ok(scope.seal_authority(&authority, cipher)?)
}

fn bundle(state: &AuthorityState) -> String {
    let root = &state.current.ca_cert_pem;
    match &state.overlap {
        None => root.clone(),
        Some(TrustOverlap::Next(next)) => format!("{root}{}", next.ca_cert_pem),
        Some(TrustOverlap::Previous(previous)) => format!("{}{root}", previous.ca_cert_pem),
    }
}

fn renewal_deadline(ca: &ClusterCaState) -> Result<i64, PkiError> {
    let issuer = ca.issuer.as_ref().ok_or(StoreError::Conflict)?;
    let expires = zilliax::Chain::from_pem(issuer.certificate_pem.clone())?
        .info()?
        .not_after;
    let root = zilliax::Chain::from_pem(ca.ca_cert_pem.clone())?
        .info()?
        .not_after;
    Ok(if expires < root {
        expires - 30 * 86400
    } else {
        expires
    })
}

#[doc = "A sealed authority snapshot with the next service or delegation deadline."]
pub struct ServiceVersion {
    state: AuthorityState,
    deadline: i64,
}

impl ServiceVersion {
    #[doc = "Detect a trust edit, credential renewal by another writer, or a local deadline."]
    #[doc = "# Errors"]
    #[doc = "Returns a storage error if the current generation cannot be read."]
    pub async fn changed(&self, store: &dyn CtrlStore) -> Result<bool, PkiError> {
        let state = store
            .get_authority(AuthorityScope::Cluster)
            .await?
            .ok_or(StoreError::Conflict)?;
        Ok(OffsetDateTime::now_utc().unix_timestamp() >= self.deadline || self.state != state)
    }
}

pub(super) async fn load(
    store: &dyn CtrlStore,
    cipher: &EnvelopeCipher,
    cfg: &ClusterCaConfig,
    scope: &AuthorityScope,
) -> Result<(Issuer, String), PkiError> {
    let now = OffsetDateTime::now_utc();
    loop {
        let mut state = if let Some(existing) = store.get_authority(scope.clone()).await? {
            existing
        } else {
            let next = AuthorityState {
                current: generate(scope, cipher, cfg)?,
                overlap: None,
            };
            match store
                .exchange_authority(scope.clone(), None, next.clone())
                .await
            {
                Ok(()) => next,
                Err(StoreError::Conflict) => continue,
                Err(err) => return Err(err.into()),
            }
        };
        let roots = bundle(&state);
        Trust::from_pem(&roots)?;
        let ca = &state.current;
        let issuer = ca.issuer.as_ref().ok_or_else(|| {
            PkiError::InvalidCertificate(
                "prepare and activate a delegated cluster signer with the trust command".into(),
            )
        })?;
        if renewal_deadline(ca)? <= now.unix_timestamp() {
            let root = cipher.open_text(scope.root_aad(), &ca.encrypted_ca_key)?;
            let algorithm = match scope {
                AuthorityScope::Cluster => cfg.ca_algorithm.into(),
                AuthorityScope::Sites(_) | AuthorityScope::Origins(_) => Algorithm::P256,
            };
            let next = Issuer::delegate_pem(
                "Nozdormu",
                &ca.ca_cert_pem,
                root.expose_secret(),
                algorithm,
                now,
            )?;
            let prior = state.clone();
            state.current.issuer = Some(scope.seal_issuer(&next, cipher)?);
            match store
                .exchange_authority(scope.clone(), Some(prior), state)
                .await
            {
                Ok(()) => return Ok((next, roots)),
                Err(StoreError::Conflict) => continue,
                Err(err) => return Err(err.into()),
            }
        }
        let key = scope.open_issuer(ca, cipher)?;
        return Ok((
            Issuer::load_pem(
                &ca.ca_cert_pem,
                &issuer.certificate_pem,
                key.expose_secret(),
                now,
            )?,
            roots,
        ));
    }
}

impl ClusterCa {
    #[doc = "Observe the active signer before loading a set of listener credentials."]
    #[doc = "# Errors"]
    #[doc = "Fails when the authority changed or cannot be read."]
    pub async fn service_version(&self) -> Result<ServiceVersion, PkiError> {
        let state = self
            .store
            .get_authority(AuthorityScope::Cluster)
            .await?
            .ok_or(StoreError::Conflict)?;
        state.current.check_issuer(&self.issuer)?;
        if bundle(&state) != self.ca_cert_pem {
            return Err(StoreError::Conflict.into());
        }
        let now = OffsetDateTime::now_utc().unix_timestamp();
        let deadline = state
            .current
            .services
            .values()
            .map(|v| v.renew_at)
            .filter(|t| *t > now)
            .fold(renewal_deadline(&state.current)?, i64::min);
        Ok(ServiceVersion { state, deadline })
    }

    #[doc = "Obtain the issuer dedicated to outgoing client identities for one tenant."]
    #[doc = "# Errors"]
    #[doc = "Returns an error on storage, protection or issuer validation failure."]
    pub async fn origin_issuer(&self, tenant: &TenantId) -> Result<Issuer, PkiError> {
        Ok(load(
            self.store.as_ref(),
            &self.cipher,
            &self.config,
            &AuthorityScope::Origins(tenant.clone()),
        )
        .await?
        .0)
    }

    #[doc = "Obtain the tenant's isolated private site issuer."]
    #[doc = "# Errors"]
    #[doc = "Returns an error on storage, protection or issuer validation failure."]
    pub async fn site_issuer(&self, tenant: &TenantId) -> Result<Issuer, PkiError> {
        Ok(load(
            self.store.as_ref(),
            &self.cipher,
            &self.config,
            &AuthorityScope::Sites(tenant.clone()),
        )
        .await?
        .0)
    }
}

#[doc = "Operator-confirmed trust distribution and signer selection."]
#[derive(Debug, Clone, Copy)]
pub enum TrustAction<'a> {
    #[doc = "Read the current verification bundle."]
    Show,
    #[doc = "Create or return the pending trust bundle."]
    Prepare,
    #[doc = "Switch to the staged signer after verifying the distributed digest."]
    Activate(&'a str),
    #[doc = "Return to the prior signer during the overlap."]
    Rollback(&'a str),
    #[doc = "Drop the retired generation after adoption."]
    Retire(&'a str),
}

#[doc = "Apply a conditional cluster trust change and export only the public anchors."]
#[doc = "# Errors"]
#[doc = "Returns an error on stale evidence, incompatible transitions or unavailable state."]
pub async fn change_cluster_trust(
    store: &dyn CtrlStore,
    cipher: &EnvelopeCipher,
    cfg: &ClusterCaConfig,
    action: TrustAction<'_>,
) -> Result<String, PkiError> {
    let scope = AuthorityScope::Cluster;
    let mut state = store
        .get_authority(scope.clone())
        .await?
        .ok_or_else(|| PkiError::InvalidCertificate("cluster trust is uninitialized".into()))?;
    let roots = bundle(&state);
    Trust::from_pem(&roots)?;
    let previous = state.clone();
    match action {
        TrustAction::Show => return Ok(roots),
        TrustAction::Prepare => match state.overlap {
            Some(TrustOverlap::Next(_)) => return Ok(roots),
            Some(TrustOverlap::Previous(_)) => return Err(StoreError::Conflict.into()),
            None => {
                cipher.open(scope.root_aad(), &state.current.encrypted_ca_key)?;
                state.overlap = Some(TrustOverlap::Next(generate(&scope, cipher, cfg)?));
            }
        },
        TrustAction::Activate(expected)
        | TrustAction::Rollback(expected)
        | TrustAction::Retire(expected) => {
            if fingerprint(roots.as_bytes()) != expected {
                return Err(StoreError::Conflict.into());
            }
            state.overlap = match (action, state.overlap.take()) {
                (TrustAction::Activate(_), Some(TrustOverlap::Next(next))) => Some(
                    TrustOverlap::Previous(std::mem::replace(&mut state.current, next)),
                ),
                (TrustAction::Rollback(_), Some(TrustOverlap::Previous(old))) => Some(
                    TrustOverlap::Next(std::mem::replace(&mut state.current, old)),
                ),
                (TrustAction::Retire(_), Some(TrustOverlap::Previous(_))) => None,
                _ => return Err(StoreError::Conflict.into()),
            };
            cipher.open(scope.root_aad(), &state.current.encrypted_ca_key)?;
        }
    }
    let result = bundle(&state);
    store
        .exchange_authority(scope, Some(previous), state)
        .await?;
    Ok(result)
}
