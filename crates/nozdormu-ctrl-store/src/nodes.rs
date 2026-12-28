use crate::{StoreError, sha256_bytes};
use nozdormu_proto::{JoinTokenInfo, NodeId, NodeRole, NodeStatusDto, Revision};
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use zilliax::Issuer;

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
        Self {
            role,
            operation,
            csr_sha256: sha256_bytes(csr.as_bytes()),
            issuer,
            sign: Box::new(move |authority| sign(authority, &csr)),
        }
    }

    fn matches(&self, issued: &NodeCertificate) -> bool {
        self.operation == issued.operation && self.csr_sha256 == issued.csr_sha256
    }

    fn issue(self) -> Result<NodeCertificate, StoreError> {
        if self.operation.is_empty()
            || self.operation.len() > 128
            || !self
                .operation
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
        {
            return Err(StoreError::InvalidInput("invalid node operation".into()));
        }
        let chain =
            (self.sign)(&self.issuer).map_err(|e| StoreError::InvalidInput(e.to_string()))?;
        let info = chain
            .info()
            .map_err(|e| StoreError::InvalidInput(e.to_string()))?;
        Ok(NodeCertificate {
            operation: self.operation,
            csr_sha256: self.csr_sha256,
            fingerprint: info.fingerprint,
            chain_pem: chain.pem().to_owned(),
            not_after_unix: info.not_after,
        })
    }
}

#[doc = "Operations serialized with the node's active and candidate credentials."]
pub enum NodeUpdate {
    #[doc = "Keep a rotation request pending through disconnection and restart."]
    RequestRotation,
    #[doc = "Withdraw the active leaf and any unconfirmed successor in one transaction."]
    Revoke {
        #[doc = "Expected active fingerprint, fencing stale commands after replacement."]
        fingerprint: String,
    },
    #[doc = "Consume a matching token and sign once, or return the original receipt."]
    Enroll {
        #[doc = "Digest of the presented secret."]
        token_sha256: [u8; 32],
        #[doc = "Trusted time used for token validation."]
        now_ms: u64,
        #[doc = "Node-owned CSR."]
        request: NodeRequest,
    },
    #[doc = "Stage a replacement authorized by the active mTLS leaf."]
    Rotate {
        #[doc = "Fingerprint observed on the requesting connection."]
        current: String,
        #[doc = "New node-owned CSR."]
        request: NodeRequest,
    },
    #[doc = "Verify stream access and optionally confirm a successful replacement session."]
    Authorize {
        #[doc = "Requested stream."]
        role: NodeRole,
        #[doc = "Authenticated TLS leaf."]
        fingerprint: String,
        #[doc = "Commit the candidate at registration after verifying the agent Hello."]
        confirm: bool,
    },
    #[doc = "Merge telemetry without replacing enrollment data."]
    Status(NodeStatusDto),
}

impl NodeUpdate {
    pub(crate) fn issuer(&self) -> Option<&Issuer> {
        match self {
            Self::Enroll { request, .. } | Self::Rotate { request, .. } => Some(&request.issuer),
            _ => None,
        }
    }
}

#[derive(Serialize, Deserialize)]
struct Registration {
    token_id: String,
    active: NodeCertificate,
    staged: Option<NodeCertificate>,
}

#[derive(Serialize, Deserialize)]
pub(crate) struct NodeRecord {
    #[serde(flatten)]
    status: NodeStatusDto,
    #[serde(default)]
    registration: Option<Registration>,
}

impl NodeRecord {
    pub(crate) fn new(node_id: NodeId) -> Self {
        Self {
            status: NodeStatusDto {
                node_id,
                role: NodeRole::Edge,
                applied_rev: Revision::ZERO,
                uptime_secs: 0,
                active_conns: 0,
                last_seen_ms: 0,
                connected: false,
                cert_not_after_unix: None,
                certificate_fingerprint: None,
                renewal_requested: false,
                certificate_revoked: false,
                capabilities: Vec::new(),
            },
            registration: None,
        }
    }

    fn enroll(
        &mut self,
        token: &JoinTokenInfo,
        request: NodeRequest,
        now_ms: u64,
    ) -> Result<NodeCertificate, StoreError> {
        if token.consumed {
            let registration = self
                .registration
                .as_ref()
                .filter(|r| {
                    !self.status.certificate_revoked
                        && r.token_id == token.token_id
                        && request.role == self.status.role
                        && request.matches(&r.active)
                })
                .ok_or(StoreError::JoinTokenAlreadyUsed)?;
            return Ok(registration.active.clone());
        }
        if now_ms >= token.expires_at_ms {
            return Err(StoreError::JoinTokenExpired);
        }
        if let Some(bound) = &token.node_id
            && bound != &self.status.node_id
        {
            return Err(StoreError::JoinTokenNodeMismatch {
                expected: bound.to_string(),
                actual: self.status.node_id.to_string(),
            });
        }
        if token.role != request.role {
            return Err(StoreError::InvalidJoinToken);
        }
        if self.registration.is_some()
            && (token.node_id.is_none() || self.status.role != request.role)
        {
            return Err(StoreError::Conflict);
        }
        let active = request.issue()?;
        self.status.certificate_revoked = false;
        self.status.last_seen_ms = now_ms;
        self.status.role = token.role;
        self.status.connected = false;
        self.status.renewal_requested = false;
        self.registration = Some(Registration {
            token_id: token.token_id.clone(),
            active: active.clone(),
            staged: None,
        });
        Ok(active)
    }
    pub(crate) fn apply(
        &mut self,
        update: NodeUpdate,
        token: Option<&JoinTokenInfo>,
    ) -> Result<(Option<NodeCertificate>, bool), StoreError> {
        if self.status.certificate_revoked
            && !matches!(
                update,
                NodeUpdate::Enroll { .. } | NodeUpdate::Revoke { .. }
            )
        {
            return Err(StoreError::Conflict);
        }
        let notify = !matches!(update, NodeUpdate::Status(_) | NodeUpdate::Rotate { .. });
        let receipt = match update {
            NodeUpdate::Revoke { fingerprint } => {
                let registration = self.registration.as_mut().ok_or(StoreError::Conflict)?;
                if registration.active.fingerprint != fingerprint {
                    return Err(StoreError::Conflict);
                }
                registration.staged = None;
                self.status.certificate_revoked = true;
                self.status.connected = false;
                self.status.renewal_requested = false;
                None
            }
            NodeUpdate::RequestRotation => {
                if self.registration.is_none() {
                    return Err(StoreError::Conflict);
                }
                self.status.renewal_requested = true;
                None
            }
            NodeUpdate::Enroll {
                now_ms, request, ..
            } => {
                let token = token.ok_or(StoreError::InvalidJoinToken)?;
                Some(self.enroll(token, request, now_ms)?)
            }
            NodeUpdate::Rotate { current, request } => {
                let registration = self.registration.as_mut().ok_or(StoreError::Conflict)?;
                if self.status.role != request.role
                    || registration.active.fingerprint != current
                    || registration.active.operation == request.operation
                    || registration.active.csr_sha256 == request.csr_sha256
                {
                    return Err(StoreError::Conflict);
                }
                if let Some(next) = &registration.staged {
                    if !request.matches(next) {
                        return Err(StoreError::Conflict);
                    }
                    return Ok((Some(next.clone()), false));
                }
                let staged = request.issue()?;
                registration.staged = Some(staged.clone());
                Some(staged)
            }
            NodeUpdate::Authorize {
                role,
                fingerprint,
                confirm,
            } => {
                let registration = self.registration.as_mut().ok_or(StoreError::Conflict)?;
                if role != self.status.role {
                    return Err(StoreError::Conflict);
                }
                if registration.active.fingerprint != fingerprint {
                    if registration
                        .staged
                        .as_ref()
                        .is_none_or(|s| s.fingerprint != fingerprint)
                    {
                        return Err(StoreError::Conflict);
                    }
                    if confirm {
                        self.status.renewal_requested = false;
                        registration.active =
                            registration.staged.take().ok_or(StoreError::Conflict)?;
                    }
                }
                None
            }
            NodeUpdate::Status(mut status) => {
                if self.status.node_id != status.node_id
                    || (self.registration.is_some() && self.status.role != status.role)
                {
                    return Err(StoreError::Conflict);
                }
                status.certificate_revoked = self.status.certificate_revoked;
                status.renewal_requested = self.status.renewal_requested;
                self.status = status;
                None
            }
        };
        if let Some(registration) = &self.registration {
            self.status.cert_not_after_unix = Some(registration.active.not_after_unix);
            self.status.certificate_fingerprint = Some(registration.active.fingerprint.clone());
        }
        Ok((receipt, notify))
    }
}
