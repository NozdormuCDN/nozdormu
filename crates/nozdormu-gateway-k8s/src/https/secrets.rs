use std::collections::BTreeMap;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use nozdormu_k8s_client::{KubeClient, ObjectMeta, OwnerReference};
use nozdormu_proto::SecretText;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;
use zilliax::hosted::{Managed, Material};
use zilliax::{Error, Result, fingerprint};

use super::HttpsPolicy;
use crate::Secret;

pub(super) const MANAGER: &str = "gateway.nozdormu.io/managed-by";
const SCOPE: &str = "gateway.nozdormu.io/gateway";
const UID: &str = "gateway.nozdormu.io/gateway-uid";
const STATE: &str = "gateway.nozdormu.io/operation";
const TLS: &str = "kubernetes.io/tls";

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(super) struct Version {
    uid: String,
    resource_version: String,
}

impl Version {
    pub(super) fn read(secret: &Secret) -> Result<Self> {
        let meta = &secret.metadata;
        Ok(Self {
            uid: meta
                .uid
                .clone()
                .filter(|value| !value.is_empty())
                .ok_or(Error::Conflict)?,
            resource_version: meta
                .resource_version
                .clone()
                .filter(|value| !value.is_empty())
                .ok_or(Error::Conflict)?,
        })
    }
}

#[derive(Serialize, Deserialize, Clone, PartialEq, Eq)]
pub(super) struct Journal {
    pub state: Managed<SecretText>,
    pub published: Option<Version>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Key {
    namespace: String,
    name: String,
    kind: &'static str,
    annotations: BTreeMap<String, String>,
    owners: Vec<OwnerReference>,
}

pub(super) fn host_error(error: impl std::fmt::Display) -> Error {
    Error::Host(error.to_string())
}

impl Key {
    fn new(policy: &HttpsPolicy, namespace: &str, name: String, kind: &'static str) -> Self {
        let mut key = Self::managed(namespace, name, kind);
        key.annotations.insert(
            SCOPE.into(),
            format!("{}/{}", policy.namespace, policy.gateway),
        );
        key
    }

    fn managed(namespace: &str, name: String, kind: &'static str) -> Self {
        Self {
            name,
            namespace: namespace.to_owned(),
            kind,
            annotations: BTreeMap::from([(MANAGER.into(), "zilliax".into())]),
            owners: Vec::new(),
        }
    }

    pub(super) fn watch(
        namespace: &str,
        hub: &str,
        name: String,
        kind: &'static str,
        owner: Option<OwnerReference>,
    ) -> Self {
        let mut key = Self::managed(namespace, name, kind);
        key.annotations
            .insert("gateway.nozdormu.io/watch-hub".into(), hub.into());
        key.owners.extend(owner);
        key
    }

    pub(super) fn state(policy: &HttpsPolicy, namespace: &str, id: &str, uid: &str) -> Self {
        let mut key = Self::new(policy, namespace, format!("{id}-state"), STATE);
        key.annotations.insert(UID.into(), uid.to_owned());
        key
    }

    pub(super) fn serving(policy: &HttpsPolicy, id: &str, uid: &str) -> Self {
        let mut key = Self::new(policy, &policy.namespace, id.to_owned(), TLS);
        key.annotations.insert(UID.into(), uid.to_owned());
        key.owners.push(OwnerReference {
            api_version: "gateway.networking.k8s.io/v1".into(),
            kind: "Gateway".into(),
            name: policy.gateway.clone(),
            uid: uid.into(),
            controller: Some(true),
            block_owner_deletion: None,
        });
        key
    }

    pub(super) fn identity(
        policy: &HttpsPolicy,
        namespace: &str,
        tenant: &str,
        public: bool,
    ) -> Self {
        let (kind, authority) = if public {
            (
                "gateway.nozdormu.io/account",
                policy.acme.directory.as_str(),
            )
        } else {
            ("gateway.nozdormu.io/issuer", "private")
        };
        let id = fingerprint(
            format!(
                "{}/{}/{tenant}/{authority}",
                policy.namespace, policy.gateway
            )
            .as_bytes(),
        );
        Self::new(
            policy,
            namespace,
            format!("zilliax-{}-identity", &id[..32]),
            kind,
        )
    }

    pub(super) fn owned(
        policy: &HttpsPolicy,
        namespace: &str,
        secret: &Secret,
    ) -> Option<(String, Self)> {
        let name = secret.metadata.name.as_str();
        let uid = secret.metadata.annotations.get(UID)?;
        let (id, key) = match secret.secret_type.as_deref()? {
            STATE => {
                let id = name.strip_suffix("-state")?;
                (id, Self::state(policy, namespace, id, uid))
            }
            TLS => (name, Self::serving(policy, name, uid)),
            _ => return None,
        };
        if !id.strip_prefix("zilliax-").is_some_and(|digest| {
            digest.len() == 32 && digest.bytes().all(|b| b.is_ascii_hexdigit())
        }) {
            return None;
        }
        key.check(secret).ok()?;
        Some((id.to_owned(), key))
    }

    pub(super) fn check(&self, secret: &Secret) -> Result<()> {
        let meta = &secret.metadata;
        if meta.name != self.name
            || meta.deletion_timestamp.is_some()
            || meta.namespace.as_ref() != Some(&self.namespace)
            || secret.secret_type.as_deref() != Some(self.kind)
            || self
                .annotations
                .iter()
                .any(|(k, v)| meta.annotations.get(k) != Some(v))
            || meta.owner_references != self.owners
        {
            return Err(Error::Host(format!(
                "unmanaged Secret {}/{}",
                self.namespace, self.name
            )));
        }
        Version::read(secret)?;
        Ok(())
    }

    pub(super) fn name(&self) -> (&str, &str) {
        (&self.namespace, &self.name)
    }

    pub(super) fn is_state(&self) -> bool {
        self.kind == STATE
    }

    pub(super) fn secret(&self, data: BTreeMap<String, String>) -> Secret {
        Secret {
            api_version: Some("v1".into()),
            kind: Some("Secret".into()),
            secret_type: Some(self.kind.into()),
            metadata: ObjectMeta {
                name: self.name.clone(),
                namespace: Some(self.namespace.clone()),
                annotations: self.annotations.clone(),
                owner_references: self.owners.clone(),
                ..Default::default()
            },
            data,
        }
    }

    pub(super) fn certificate(&self, material: &Material<SecretText>) -> Secret {
        self.secret(BTreeMap::from([
            ("tls.crt".into(), BASE64.encode(&material.chain_pem)),
            ("tls.key".into(), BASE64.encode(material.key.as_bytes())),
        ]))
    }

    pub(super) fn encode(&self, record: &impl Serialize) -> Result<Secret> {
        let body = Zeroizing::new(serde_json::to_vec(record)?);
        Ok(self.secret(BTreeMap::from([(
            "record.json".into(),
            BASE64.encode(&*body),
        )])))
    }

    pub(super) fn decode<T: DeserializeOwned>(&self, secret: &Secret) -> Result<T> {
        self.check(secret)?;
        let body = Zeroizing::new(
            BASE64
                .decode(secret.data.get("record.json").ok_or(Error::Protection)?)
                .map_err(|_| Error::Protection)?,
        );
        Ok(serde_json::from_slice(&body)?)
    }

    fn path(&self) -> String {
        format!(
            "/api/v1/namespaces/{}/secrets/{}",
            self.namespace, self.name
        )
    }

    pub(super) async fn read(&self, client: &KubeClient) -> Result<Option<Secret>> {
        match client.get_json(&self.path()).await {
            Ok(secret) => {
                self.check(&secret)?;
                Ok(Some(secret))
            }
            Err(err) if err.is_not_found() => Ok(None),
            Err(err) => Err(host_error(err)),
        }
    }

    pub(super) async fn create_or_read(
        &self,
        client: &KubeClient,
        desired: Secret,
    ) -> Result<Secret> {
        match self.put(client, None, desired).await {
            Err(Error::Conflict) => self.read(client).await?.ok_or(Error::Conflict),
            other => other,
        }
    }

    pub(super) async fn put(
        &self,
        client: &KubeClient,
        prior: Option<&Secret>,
        mut desired: Secret,
    ) -> Result<Secret> {
        let result: Secret = if let Some(prior) = prior {
            self.check(prior)?;
            if prior.data == desired.data {
                return Ok(prior.clone());
            }
            desired.metadata.clone_from(&prior.metadata);
            client.replace_json(&self.path(), &desired).await
        } else {
            let collection = format!("/api/v1/namespaces/{}/secrets", self.namespace);
            client.create_json(&collection, &desired).await
        }
        .map_err(|error| {
            if error.is_conflict() {
                Error::Conflict
            } else {
                host_error(error)
            }
        })?;
        self.check(&result)?;
        if desired.data != result.data
            || prior.is_some_and(|old| old.metadata.uid != result.metadata.uid)
        {
            return Err(Error::Conflict);
        }
        Ok(result)
    }

    pub(super) async fn delete(&self, client: &KubeClient, prior: &Secret) -> Result<()> {
        self.check(prior)?;
        let version = Version::read(prior)?;
        client
            .delete_version(&self.path(), &version.uid, &version.resource_version)
            .await
            .map_err(host_error)
    }
}
