use nozdormu_ctrl_store::{
    AuthorityScope, AuthorityState, ClusterCaState, CtrlStore, EnvelopeCipher, SealedIdentity,
    SecretAad, StoreError, TrustOverlap, now_unix_ms,
};
use nozdormu_proto::TenantId;
use time::{Duration, OffsetDateTime};
use zilliax::{Algorithm, Authority, Issuer, Trust, fingerprint};

use super::{ClusterCa, ClusterCaConfig, PkiError};

fn root_aad(scope: &AuthorityScope) -> SecretAad<'_> {
    match scope {
        AuthorityScope::Cluster => SecretAad::cluster_ca(),
        AuthorityScope::Sites(tenant) => SecretAad::new(tenant.as_str(), "sites_ca", "root"),
    }
}

fn seal_issuer(
    issuer: &Issuer,
    cipher: &EnvelopeCipher,
    scope: &AuthorityScope,
) -> Result<SealedIdentity, PkiError> {
    Ok(SealedIdentity {
        certificate_pem: issuer.certificate_pem().to_owned(),
        key: cipher.seal(
            SecretAad::new(
                &scope.key(),
                "issuer",
                &fingerprint(issuer.root_pem().as_bytes()),
            ),
            issuer.key_pem().as_bytes(),
        )?,
    })
}

fn generate(
    scope: &AuthorityScope,
    cipher: &EnvelopeCipher,
    cfg: &ClusterCaConfig,
) -> Result<ClusterCaState, PkiError> {
    let (label, algorithm) = match scope {
        AuthorityScope::Cluster => (cfg.ca_common_name.as_str(), cfg.ca_algorithm.into()),
        AuthorityScope::Sites(_) => ("Nozdormu private sites", Algorithm::P256),
    };
    let authority = Authority::generate_with_lifetime(
        label,
        algorithm,
        OffsetDateTime::now_utc(),
        Duration::days(i64::from(cfg.ca_validity_days)),
    )?;
    Ok(ClusterCaState {
        ca_cert_pem: authority.root_pem().to_owned(),
        encrypted_ca_key: cipher.seal(root_aad(scope), authority.root_key_pem().as_bytes())?,
        created_at_ms: now_unix_ms(),
        services: std::collections::BTreeMap::new(),
        issuer: Some(seal_issuer(&authority.issuer, cipher, scope)?),
    })
}

fn bundle(state: &AuthorityState) -> String {
    let root = &state.current.ca_cert_pem;
    match &state.overlap {
        None => root.clone(),
        Some(TrustOverlap::Next(next)) => format!("{root}{}", next.ca_cert_pem),
        Some(TrustOverlap::Previous(previous)) => format!("{}{root}", previous.ca_cert_pem),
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
        let deadline = zilliax::Chain::from_pem(issuer.certificate_pem.clone())?
            .info()?
            .not_after;
        let root_deadline = zilliax::Chain::from_pem(ca.ca_cert_pem.clone())?
            .info()?
            .not_after;
        if deadline < now.unix_timestamp() + 30 * 86400 && deadline < root_deadline {
            let root = cipher.open_text(root_aad(scope), &ca.encrypted_ca_key)?;
            let algorithm = match scope {
                AuthorityScope::Cluster => cfg.ca_algorithm.into(),
                AuthorityScope::Sites(_) => Algorithm::P256,
            };
            let next = Issuer::delegate_pem(
                "Nozdormu",
                &ca.ca_cert_pem,
                root.expose_secret(),
                algorithm,
                now,
            )?;
            let prior = state.clone();
            state.current.issuer = Some(seal_issuer(&next, cipher, scope)?);
            match store
                .exchange_authority(scope.clone(), Some(prior), state)
                .await
            {
                Ok(()) => return Ok((next, roots)),
                Err(StoreError::Conflict) => continue,
                Err(err) => return Err(err.into()),
            }
        }
        let key = cipher.open_text(
            SecretAad::new(
                &scope.key(),
                "issuer",
                &fingerprint(ca.ca_cert_pem.as_bytes()),
            ),
            &issuer.key,
        )?;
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
                cipher.open(root_aad(&scope), &state.current.encrypted_ca_key)?;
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
            cipher.open(root_aad(&scope), &state.current.encrypted_ca_key)?;
        }
    }
    let result = bundle(&state);
    store
        .exchange_authority(scope, Some(previous), state)
        .await?;
    Ok(result)
}
