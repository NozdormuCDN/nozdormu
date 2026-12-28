use crate::StoreError;
use nozdormu_node::Registration;
pub use nozdormu_node::{NodeCertificate, NodeRequest};
use nozdormu_proto::{JoinTokenInfo, NodeId, NodeRole, NodeStatusDto, Revision};
use serde::{Deserialize, Serialize};
use zilliax::Issuer;

fn registration_error(error: zilliax::Error) -> StoreError {
    match error {
        zilliax::Error::Conflict => StoreError::Conflict,
        err => StoreError::InvalidInput(err.to_string()),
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
    #[doc = "Issue a separate mesh credential under the authenticated Edge registration."]
    Mesh {
        #[doc = "WatchHub certificate authorizing the peer CSR."]
        current: String,
        #[doc = "Mesh-specific signing request."]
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
            Self::Enroll { request, .. }
            | Self::Rotate { request, .. }
            | Self::Mesh { request, .. } => Some(request.issuer()),
            _ => None,
        }
    }
}

#[derive(Serialize, Deserialize)]
pub(crate) struct NodeRecord {
    #[serde(flatten)]
    status: NodeStatusDto,
    #[serde(default)]
    registration: Option<Registration>,
    #[serde(default)]
    mesh: Option<NodeCertificate>,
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
            mesh: None,
        }
    }

    fn enroll(
        &mut self,
        token: &JoinTokenInfo,
        request: NodeRequest,
        now_ms: u64,
    ) -> Result<NodeCertificate, StoreError> {
        if token.consumed {
            return self
                .registration
                .as_ref()
                .filter(|_| !self.status.certificate_revoked && request.role() == self.status.role)
                .and_then(|registration| registration.replay(&token.token_id, &request))
                .cloned()
                .ok_or(StoreError::JoinTokenAlreadyUsed);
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
        if token.role != request.role() {
            return Err(StoreError::InvalidJoinToken);
        }
        if self.registration.is_some()
            && (token.node_id.is_none() || self.status.role != request.role())
        {
            return Err(StoreError::Conflict);
        }
        let registration =
            Registration::enroll(token.token_id.clone(), request).map_err(registration_error)?;
        let active = registration.active().clone();
        self.status.certificate_revoked = false;
        self.status.last_seen_ms = now_ms;
        self.status.role = token.role;
        self.status.connected = false;
        self.status.renewal_requested = false;
        self.mesh = None;
        self.registration = Some(registration);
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
        let notify = !matches!(
            update,
            NodeUpdate::Status(_) | NodeUpdate::Rotate { .. } | NodeUpdate::Mesh { .. }
        );
        let receipt = match update {
            NodeUpdate::Revoke { fingerprint } => {
                let registration = self.registration.as_mut().ok_or(StoreError::Conflict)?;
                if registration.active().fingerprint != fingerprint {
                    return Err(StoreError::Conflict);
                }
                registration.discard_staged();
                self.mesh = None;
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
                if self.status.role != request.role() {
                    return Err(StoreError::Conflict);
                }
                Some(
                    registration
                        .stage(&current, request)
                        .map_err(registration_error)?,
                )
            }
            NodeUpdate::Mesh { current, request } => {
                let registration = self.registration.as_ref().ok_or(StoreError::Conflict)?;
                if self.status.role != NodeRole::Edge
                    || registration.active().fingerprint != current
                {
                    return Err(StoreError::Conflict);
                }
                let certificate = request
                    .issue_peer(self.mesh.as_ref())
                    .map_err(registration_error)?;
                self.mesh = Some(certificate.clone());
                Some(certificate)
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
                if registration
                    .authorize(&fingerprint, confirm)
                    .map_err(registration_error)?
                {
                    self.status.renewal_requested = false;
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
            self.status.cert_not_after_unix = Some(registration.active().not_after_unix);
            self.status.certificate_fingerprint = Some(registration.active().fingerprint.clone());
        }
        Ok((receipt, notify))
    }
}
