use nozdormu_proto::{EnrollResponse, NodeCsr, NodeId, NodeRole};
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use time::OffsetDateTime;
use zilliax::{Algorithm, Error, Identity, Issuer, Profile, Result};

#[doc = "Replica-independent DNS identity used together with a unique mesh principal URI."]
pub const MESH_SERVER_NAME: &str = "nozdormu-mesh.internal";

#[doc = "The authenticated role of a node-owned key pair."]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CredentialKind {
    #[doc = "WatchHub client with a single node URI."]
    Agent,
    #[doc = "Mesh relay with client and server usage."]
    MeshPeer,
}

impl CredentialKind {
    fn profile(self) -> Profile {
        match self {
            Self::Agent => Profile::Client,
            Self::MeshPeer => Profile::Peer,
        }
    }

    #[doc = "Build the exact subject authorized for this principal and role."]
    #[doc = "# Errors"]
    #[doc = "Rejects invalid node identifiers or SANs."]
    pub fn identity(self, node: &NodeId, algorithm: Algorithm) -> Result<Identity> {
        if !node.is_valid() {
            return Err(Error::Invalid("invalid node identifier"));
        }
        let mut identity = Identity::new(self.profile());
        if self == Self::MeshPeer {
            identity.names.insert(MESH_SERVER_NAME.into());
        }
        identity.algorithm = algorithm;
        identity.with_uri(node.identity_uri())
    }

    #[doc = "Resolve a principal after the transport authenticates its certificate chain."]
    #[doc = "# Errors"]
    #[doc = "Rejects ambiguous principals, incorrect EKUs and invalid node identifiers."]
    pub fn authenticated_node(self, der: &[u8]) -> Result<NodeId> {
        zilliax::principal_uri(der, self.profile())?
            .strip_prefix(NodeId::URI_PREFIX)
            .map(NodeId::from)
            .filter(NodeId::is_valid)
            .ok_or(Error::Invalid("invalid node URI"))
    }
}

#[doc = "A public certificate receipt bound to an exact enrollment operation."]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeCertificate {
    #[doc = "Stable identifier chosen by the requesting agent."]
    pub operation: String,
    csr_sha256: [u8; 32],
    #[doc = "SHA-256 of the signed leaf DER."]
    pub fingerprint: String,
    #[doc = "Verified client certificate chain."]
    pub chain_pem: String,
    #[doc = "Leaf expiration in Unix seconds."]
    pub not_after_unix: i64,
}

type NodeSigner = dyn FnOnce(&Issuer) -> zilliax::Result<zilliax::Chain> + Send;

#[doc = "A local signing operation invoked only after the store authorizes the node and CSR."]
pub struct NodeRequest {
    kind: CredentialKind,
    role: NodeRole,
    operation: String,
    csr_sha256: [u8; 32],
    issuer: Arc<Issuer>,
    sign: Box<NodeSigner>,
}

impl NodeRequest {
    #[doc = "Bind the request digest to the exact CSR passed to the issuer."]
    pub fn new(
        role: NodeRole,
        operation: String,
        csr: String,
        issuer: Arc<Issuer>,
        sign: impl FnOnce(&Issuer, &str) -> zilliax::Result<zilliax::Chain> + Send + 'static,
    ) -> Self {
        let mut csr_sha256 = [0u8; 32];
        csr_sha256.copy_from_slice(
            aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, csr.as_bytes()).as_ref(),
        );
        Self {
            kind: CredentialKind::Agent,
            role,
            operation,
            csr_sha256,
            issuer,
            sign: Box::new(move |authority| sign(authority, &csr)),
        }
    }

    #[doc = "Select the credential profile and bind the URI to the authenticated node ID."]
    #[doc = "# Errors"]
    #[doc = "Rejects an invalid node ID or subject policy."]
    pub fn from_csr(
        csr: NodeCsr,
        issuer: Arc<Issuer>,
        algorithm: Algorithm,
        lifetime_seconds: u32,
        kind: CredentialKind,
    ) -> Result<Self> {
        if kind == CredentialKind::MeshPeer && csr.role != NodeRole::Edge {
            return Err(Error::Policy("mesh peers must be Edge nodes"));
        }
        let mut identity = kind.identity(&csr.node_id, algorithm)?;
        identity.lifetime_seconds = lifetime_seconds;
        identity.validate()?;
        let mut request = Self::new(
            csr.role,
            csr.operation,
            csr.csr_pem,
            issuer,
            move |issuer, pem| issuer.sign(&identity, pem, OffsetDateTime::now_utc()),
        );
        request.kind = kind;
        Ok(request)
    }

    #[doc = "Issuer that must still hold the signing epoch on commit."]
    #[must_use]
    pub fn issuer(&self) -> &Issuer {
        &self.issuer
    }

    #[doc = "Requested stream role."]
    #[must_use]
    pub const fn role(&self) -> NodeRole {
        self.role
    }

    #[doc = "Sign or replay a distinct mesh credential authorized by the active agent."]
    #[doc = "# Errors"]
    #[doc = "Rejects cross-profile use, operation reuse with a new key and repeated CSRs."]
    pub fn issue_peer(self, prior: Option<&NodeCertificate>) -> Result<NodeCertificate> {
        if self.kind != CredentialKind::MeshPeer {
            return Err(Error::Policy("expected a mesh credential"));
        }
        if let Some(issued) = prior {
            if self.matches(issued) {
                return Ok(issued.clone());
            }
            if self.operation == issued.operation || self.csr_sha256 == issued.csr_sha256 {
                return Err(Error::Conflict);
            }
        }
        self.issue()
    }

    fn matches(&self, issued: &NodeCertificate) -> bool {
        self.operation == issued.operation && self.csr_sha256 == issued.csr_sha256
    }

    fn issue(self) -> Result<NodeCertificate> {
        if self.operation.is_empty()
            || self.operation.len() > 128
            || !self
                .operation
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
        {
            return Err(Error::Invalid("invalid node operation"));
        }
        let chain = (self.sign)(&self.issuer)?;
        let info = chain.info()?;
        Ok(NodeCertificate {
            operation: self.operation,
            csr_sha256: self.csr_sha256,
            fingerprint: info.fingerprint,
            chain_pem: chain.pem().to_owned(),
            not_after_unix: info.not_after,
        })
    }
}

impl NodeCertificate {
    #[doc = "Return the public enrollment receipt and trust bundle to the node."]
    #[must_use]
    pub fn response(self, roots: String) -> EnrollResponse {
        EnrollResponse {
            operation: self.operation,
            cluster_ca_pem: roots,
            node_cert_pem: self.chain_pem,
            not_after_unix: self.not_after_unix,
        }
    }
}

#[doc = "A durable node registration with at most one unconfirmed replacement."]
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Registration {
    token_id: String,
    active: NodeCertificate,
    staged: Option<NodeCertificate>,
}

impl Registration {
    #[doc = "Sign the first request after authenticating the bootstrap identity."]
    #[doc = "# Errors"]
    #[doc = "Rejects invalid operations or CSRs."]
    pub fn enroll(token_id: String, request: NodeRequest) -> Result<Self> {
        if request.kind != CredentialKind::Agent {
            return Err(Error::Policy("expected a WatchHub credential"));
        }
        Ok(Self {
            token_id,
            active: request.issue()?,
            staged: None,
        })
    }

    #[doc = "Current credential confirmed for this node."]
    #[must_use]
    pub const fn active(&self) -> &NodeCertificate {
        &self.active
    }

    #[doc = "Return a prior receipt only for the same bootstrap identity, operation and CSR."]
    #[must_use]
    pub fn replay(&self, token_id: &str, request: &NodeRequest) -> Option<&NodeCertificate> {
        (request.kind == CredentialKind::Agent
            && self.token_id == token_id
            && request.matches(&self.active))
        .then_some(&self.active)
    }

    #[doc = "Prepare or replay the single pending replacement authorized by the current peer."]
    #[doc = "# Errors"]
    #[doc = "Conflicting keys, operations and stale caller fingerprints fail before signing."]
    pub fn stage(&mut self, current: &str, request: NodeRequest) -> Result<NodeCertificate> {
        if request.kind != CredentialKind::Agent
            || self.active.fingerprint != current
            || self.active.operation == request.operation
            || self.active.csr_sha256 == request.csr_sha256
        {
            return Err(Error::Conflict);
        }
        if let Some(next) = &self.staged {
            if !request.matches(next) {
                return Err(Error::Conflict);
            }
            return Ok(next.clone());
        }
        let staged = request.issue()?;
        self.staged = Some(staged.clone());
        Ok(staged)
    }

    #[doc = "Authorize an authenticated fingerprint. Return true on a new Hello promotion."]
    #[doc = "# Errors"]
    #[doc = "Rejects retired or unknown credentials."]
    pub fn authorize(&mut self, fingerprint: &str, confirm: bool) -> Result<bool> {
        if self.active.fingerprint == fingerprint {
            return Ok(false);
        }
        if self
            .staged
            .as_ref()
            .is_none_or(|next| next.fingerprint != fingerprint)
        {
            return Err(Error::Conflict);
        }
        if confirm {
            self.active = self.staged.take().ok_or(Error::Conflict)?;
        }
        Ok(confirm)
    }

    #[doc = "Invalidate the pending replacement when withdrawing the current credential."]
    pub fn discard_staged(&mut self) {
        self.staged = None;
    }
}
