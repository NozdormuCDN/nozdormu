use std::collections::BTreeMap;
use std::sync::Arc;

use base64::{Engine as _, engine::general_purpose::STANDARD};
use nozdormu_k8s_client::{KubeClient, ObjectMeta, OwnerReference};
use nozdormu_node::{NodeRequest, Registration};
use nozdormu_proto::{EnrollRequest, EnrollResponse, NodeCsr, NodeId, NodeRole};
use serde::Deserialize;
use serde_json::json;
use time::OffsetDateTime;
use zilliax::{Algorithm, Bundle, Error, Identity, Issuer, Result, fingerprint, normalize_name};

use super::issuers::Delegation;
use super::secrets::{Key, host_error};
use crate::Secret;

pub(crate) const WATCH_NODE: &str = "gateway.nozdormu.io/watch-node";

#[doc = "Trust boundary of one Kubernetes WatchHub Service."]
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WatchConfig {
    #[doc = "Service name in the controller's Lease namespace."]
    pub service: String,
    #[doc = "Dedicated `ServiceAccount` name of the subscribing Edge Pods."]
    pub edge_account: String,
    #[doc = "Requested lifetime of service and node leaves in seconds."]
    pub lifetime_seconds: u32,
}

impl WatchConfig {
    #[doc = "WatchHub identity and audience are scoped to the Service DNS name."]
    #[doc = "# Errors"]
    #[doc = "Rejects invalid names or unsupported lifetimes."]
    pub fn identity(&self, namespace: &str) -> Result<Identity> {
        for name in [namespace, &self.service, &self.edge_account] {
            if normalize_name(name)? != name || name.contains(['.', '*', ':']) {
                return Err(Error::Policy("invalid WatchHub name"));
            }
        }
        let mut identity = Identity::server([format!("{}.{namespace}.svc", self.service)])?;
        identity.algorithm = Algorithm::MlDsa65;
        identity.lifetime_seconds = self.lifetime_seconds;
        identity.validate()?;
        Ok(identity)
    }

    fn audience(&self, namespace: &str) -> String {
        format!("https://{}.{namespace}.svc", self.service)
    }
}

#[derive(Deserialize)]
pub(super) struct Pod {
    metadata: ObjectMeta,
    spec: PodSpec,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct PodSpec {
    service_account_name: String,
}

impl Pod {
    pub(super) fn uid(&self, config: &WatchConfig, namespace: &str, node: &NodeId) -> Result<&str> {
        if self.metadata.namespace.as_deref() != Some(namespace)
            || self.metadata.name != node.as_str()
            || self.metadata.deletion_timestamp.is_some()
            || self.spec.service_account_name != config.edge_account
        {
            return Err(Error::Policy("invalid Edge Pod"));
        }
        self.metadata
            .uid
            .as_deref()
            .filter(|id| !id.is_empty())
            .ok_or(Error::Missing("Pod UID"))
    }
}

#[derive(Deserialize)]
pub(super) struct Review {
    status: ReviewStatus,
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct ReviewStatus {
    authenticated: bool,
    audiences: Vec<String>,
    user: User,
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct User {
    username: String,
    extra: BTreeMap<String, Vec<String>>,
}

impl Review {
    pub(super) fn authorizes(
        &self,
        config: &WatchConfig,
        namespace: &str,
        node: &NodeId,
        uid: &str,
    ) -> bool {
        let user = &self.status.user;
        self.status.authenticated
            && self.status.audiences.contains(&config.audience(namespace))
            && user.username == format!("system:serviceaccount:{namespace}:{}", config.edge_account)
            && user
                .extra
                .get("authentication.kubernetes.io/pod-name")
                .is_some_and(|names| names == &[node.as_str()])
            && user
                .extra
                .get("authentication.kubernetes.io/pod-uid")
                .is_some_and(|uids| uids == &[uid])
    }
}

#[doc = "Deployment-owned WatchHub trust and Pod-bound public CSR receipts."]
pub struct WatchAuthority {
    client: KubeClient,
    namespace: String,
    config: WatchConfig,
    identity: Identity,
    signer: Key,
    roots: String,
}

impl WatchAuthority {
    #[doc = "Reuse or initialize a deployment issuer and publish its public anchor for volume projection."]
    #[doc = "# Errors"]
    #[doc = "Rejects ownership conflicts, missing signing state and unverified trust changes."]
    pub async fn open(client: KubeClient, namespace: String, config: WatchConfig) -> Result<Self> {
        let identity = config.identity(&namespace)?;
        let service = &config.service;
        let signer = Key::watch(
            &namespace,
            service,
            format!("{service}-issuer"),
            "gateway.nozdormu.io/watch-issuer",
            None,
        );
        let trust = Key::watch(
            &namespace,
            service,
            format!("{service}-trust"),
            "gateway.nozdormu.io/watch-trust",
            None,
        );
        let now = OffsetDateTime::now_utc();
        let anchor = trust.read(&client).await?;
        let saved = match signer.read(&client).await? {
            Some(stored) => stored,
            None if anchor.is_some() => return Err(Error::Missing("WatchHub signing authority")),
            None => {
                let delegation = Delegation::generate("WatchHub", Algorithm::MlDsa87, now)?;
                signer
                    .create_or_read(&client, signer.encode(&delegation)?)
                    .await?
            }
        };
        let issuer = signer.decode::<Delegation>(&saved)?.issuer(now)?;
        let desired = trust.secret(BTreeMap::from([(
            "ca.crt".into(),
            STANDARD.encode(issuer.root_pem()),
        )]));
        let actual = match anchor {
            Some(stored) => stored,
            None => trust.create_or_read(&client, desired.clone()).await?,
        };
        if actual.data != desired.data {
            return Err(Error::Protection);
        }
        Ok(Self {
            client,
            namespace,
            config,
            identity,
            signer,
            roots: issuer.root_pem().to_owned(),
        })
    }

    #[doc = "Public deployment anchor."]
    #[must_use]
    pub fn roots(&self) -> &str {
        &self.roots
    }

    #[doc = "Algorithm required in each Edge CSR."]
    #[must_use]
    pub const fn algorithm(&self) -> Algorithm {
        self.identity.algorithm
    }

    async fn issuer(&self) -> Result<Issuer> {
        let saved = self
            .signer
            .read(&self.client)
            .await?
            .ok_or(Error::Missing("WatchHub signing authority"))?;
        let issuer = self
            .signer
            .decode::<Delegation>(&saved)?
            .issuer(OffsetDateTime::now_utc())?;
        if issuer.root_pem() != self.roots {
            return Err(Error::Conflict);
        }
        Ok(issuer)
    }

    #[doc = "Issue a fresh server identity for one local listener."]
    #[doc = "# Errors"]
    #[doc = "Rejects stale signers and invalid leaf policies."]
    pub async fn server(&self) -> Result<Bundle> {
        self.issuer()
            .await?
            .issue(&self.identity, OffsetDateTime::now_utc())
    }

    async fn pod(&self, node: &NodeId) -> Result<(String, Key)> {
        if !node.is_valid() {
            return Err(Error::Policy("invalid Edge node"));
        }
        let path = format!("/api/v1/namespaces/{}/pods/{node}", self.namespace);
        let pod: Pod = self.client.get_json(&path).await.map_err(host_error)?;
        let uid = pod.uid(&self.config, &self.namespace, node)?;
        let owner = OwnerReference {
            api_version: "v1".into(),
            kind: "Pod".into(),
            name: node.to_string(),
            uid: uid.into(),
            controller: None,
            block_owner_deletion: None,
        };
        let id = fingerprint(format!("{}/{uid}", self.config.service).as_bytes());
        let key = Key::watch(
            &self.namespace,
            &self.config.service,
            format!("zilliax-{}-node", &id[..32]),
            WATCH_NODE,
            Some(owner),
        );
        Ok((uid.to_owned(), key))
    }

    async fn request(&self, csr: NodeCsr) -> Result<NodeRequest> {
        if csr.role != NodeRole::Edge {
            return Err(Error::Policy("expected Edge CSR"));
        }
        NodeRequest::from_csr(
            csr,
            Arc::new(self.issuer().await?),
            self.algorithm(),
            self.identity.lifetime_seconds,
            nozdormu_node::CredentialKind::Agent,
        )
    }

    #[doc = "Verify the bound `ServiceAccount` token and commit a Pod-owned public receipt."]
    #[doc = "# Errors"]
    #[doc = "Rejects wrong audiences, namespaces, accounts, Pods, roles and conflicting operations."]
    pub async fn enroll(&self, enrollment: EnrollRequest) -> Result<EnrollResponse> {
        let node = &enrollment.request.node_id;
        let (uid, key) = self.pod(node).await?;
        let token_review = json!({
            "apiVersion": "authentication.k8s.io/v1",
            "kind": "TokenReview",
            "spec": {
                "token": enrollment.join_token,
                "audiences": [self.config.audience(&self.namespace)]
            }
        });
        let review: Review = self
            .client
            .create_json("/apis/authentication.k8s.io/v1/tokenreviews", &token_review)
            .await
            .map_err(host_error)?;
        if !review.authorizes(&self.config, &self.namespace, node, &uid) {
            return Err(Error::Policy("Edge Pod token rejected"));
        }
        let request = self.request(enrollment.request).await?;
        if let Some(saved) = key.read(&self.client).await? {
            let registration: Registration = key.decode(&saved)?;
            let prior = registration.replay(&uid, &request).ok_or(Error::Conflict)?;
            return Ok(prior.clone().response(self.roots().to_owned()));
        }
        let registration = Registration::enroll(uid, request)?;
        key.put(&self.client, None, key.encode(&registration)?)
            .await?;
        Ok(registration
            .active()
            .clone()
            .response(self.roots().to_owned()))
    }

    async fn registration(&self, node: &NodeId) -> Result<(Key, Secret, Registration)> {
        let (_, key) = self.pod(node).await?;
        let saved = key
            .read(&self.client)
            .await?
            .ok_or(Error::Missing("Edge registration"))?;
        let registration = key.decode(&saved)?;
        Ok((key, saved, registration))
    }

    #[doc = "Issue a replacement using the authenticated active Edge certificate."]
    #[doc = "# Errors"]
    #[doc = "Rejects retired identities and conflicting rotation requests."]
    pub async fn rotate(
        &self,
        node: &NodeId,
        current: &str,
        csr: NodeCsr,
    ) -> Result<EnrollResponse> {
        if node != &csr.node_id {
            return Err(Error::Policy("CSR must match the authenticated node"));
        }
        let request = self.request(csr).await?;
        let (key, saved, mut registration) = self.registration(node).await?;
        let staged = registration.stage(current, request)?;
        key.put(&self.client, Some(&saved), key.encode(&registration)?)
            .await?;
        Ok(staged.response(self.roots().to_owned()))
    }

    #[doc = "Require live Pod membership and promote a staged certificate only on its authenticated Hello."]
    #[doc = "# Errors"]
    #[doc = "Rejects terminated Pods, stale or unknown certificates and concurrent writes."]
    pub async fn authorize(&self, node: &NodeId, leaf: &str, confirm: bool) -> Result<()> {
        let (key, saved, mut registration) = self.registration(node).await?;
        if registration.authorize(leaf, confirm)? {
            key.put(&self.client, Some(&saved), key.encode(&registration)?)
                .await?;
        }
        Ok(())
    }
}
