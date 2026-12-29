mod tls;
mod watch;

use crate::CredentialKind;
use bytes::Bytes;
use http::header::{CONTENT_TYPE, HOST};
use http::{Method, Request, StatusCode};
use http_body_util::{BodyExt as _, Full, Limited};
use hyper::client::conn::{http1, http2};
use hyper_util::rt::{TokioExecutor, TokioIo};
use nozdormu_proto::{EnrollRequest, EnrollResponse, NodeCsr, NodeId, NodeRole, SecretText};
use rustls::ClientConfig;
use serde::de::DeserializeOwned;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use zeroize::Zeroizing;
use zilliax::{Chain, Credentials, Enrollment, Identity};

pub use tls::{ParsedEndpoint, build_server_auth_client_config};
pub use watch::{Watch, WatchFrame, send_frame};

const TIMEOUT: Duration = Duration::from_secs(15);

#[doc = "Failures during node registration, credential rotation or frame delivery."]
#[derive(thiserror::Error, Debug)]
pub enum Error {
    #[doc = "Authenticated request rejected."]
    #[error("WatchHub returned HTTP {0}")]
    Rejected(StatusCode),
    #[doc = "Invalid local configuration or identity."]
    #[error("{0}")]
    Config(String),
    #[doc = "Missing registration token."]
    #[error("missing join token and persisted credentials")]
    MissingJoinToken,
    #[doc = "TLS setup or handshake failure."]
    #[error("{0}")]
    Tls(String),
    #[doc = "Invalid certificate exchange or stream framing."]
    #[error("{0}")]
    Protocol(&'static str),
    #[doc = "Control-plane deadline elapsed."]
    #[error("WatchHub request timed out")]
    Timeout(#[from] tokio::time::error::Elapsed),
    #[doc = "Filesystem or socket I/O failure."]
    #[error(transparent)]
    Io(#[from] std::io::Error),
    #[doc = "Credential error."]
    #[error(transparent)]
    Credential(#[from] zilliax::Error),
    #[doc = "Request error."]
    #[error(transparent)]
    Request(#[from] http::Error),
    #[doc = "HTTP transport failure."]
    #[error(transparent)]
    Http(#[from] hyper::Error),
    #[doc = "Invalid JSON message."]
    #[error(transparent)]
    Json(#[from] serde_json::Error),
    #[doc = "Frame error."]
    #[error(transparent)]
    Frame(#[from] nozdormu_proto::ProtoError),
}

#[doc = "The agent's configuration borrowed for a connection or renewal."]
pub struct Client<'a> {
    #[doc = "Principal registered on this node."]
    pub node_id: &'a NodeId,
    #[doc = "Stream authorized by the enrollment token."]
    pub role: NodeRole,
    #[doc = "Private node state."]
    pub state_dir: &'a Path,
    #[doc = "Enrollment HTTPS endpoint."]
    pub enroll_url: &'a str,
    #[doc = "WatchHub mTLS endpoint."]
    pub watch_url: &'a str,
    #[doc = "Bootstrap token."]
    pub join_token: Option<&'a str>,
    #[doc = "Bootstrap token file."]
    pub join_token_path: Option<&'a Path>,
    #[doc = "Pinned server trust."]
    pub ctrl_ca_pem: Option<&'a str>,
    #[doc = "Server trust file."]
    pub ctrl_ca_path: Option<&'a Path>,
}

impl Client<'_> {
    fn dir(&self, kind: CredentialKind) -> PathBuf {
        self.state_dir.join(match kind {
            CredentialKind::Agent => "identity",
            CredentialKind::MeshPeer => "mesh",
        })
    }

    fn ca(&self) -> Result<Option<String>, Error> {
        if let Some(pem) = self.ctrl_ca_pem {
            return Ok(Some(pem.to_owned()));
        }
        Ok(self.ctrl_ca_path.map(fs::read_to_string).transpose()?)
    }

    fn token(&self) -> Result<SecretText, Error> {
        if let Some(token) = self.join_token.map(str::trim).filter(|s| !s.is_empty()) {
            return Ok(token.into());
        }
        if let Some(path) = self.join_token_path {
            let value = Zeroizing::new(fs::read_to_string(path)?);
            if !value.trim().is_empty() {
                return Ok(value.trim().into());
            }
        }
        Err(Error::MissingJoinToken)
    }

    fn validate(&self, kind: CredentialKind, identity: &Identity) -> Result<(), Error> {
        if identity != &kind.identity(self.node_id, identity.algorithm)? {
            return Err(Error::Protocol(
                "credential belongs to a different node or profile",
            ));
        }
        Ok(())
    }

    fn current(&self, kind: CredentialKind) -> Result<Option<Credentials>, Error> {
        match Credentials::current(&self.dir(kind)) {
            Ok(Some(current)) => {
                self.validate(kind, &current.identity)?;
                Ok(Some(current))
            }
            Ok(None) | Err(zilliax::Error::Expired) => Ok(None),
            Err(err) => Err(err.into()),
        }
    }

    fn resume(
        &self,
        kind: CredentialKind,
    ) -> Result<Option<(Enrollment, Option<Credentials>)>, Error> {
        let Some(request) = Enrollment::resume(&self.dir(kind))? else {
            return Ok(None);
        };
        self.validate(kind, request.identity())?;
        match request.staged() {
            Ok(staged) => Ok(Some((request, staged))),
            Err(zilliax::Error::Expired) => {
                request.discard()?;
                Ok(None)
            }
            Err(err) => Err(err.into()),
        }
    }

    #[doc = "Load a local credential or resume the exact bootstrap request after an interruption."]
    #[doc = "# Errors"]
    #[doc = "Rejects invalid stored credentials, transport failures and unauthorized enrollment."]
    pub async fn ensure(&self) -> Result<(), Error> {
        ParsedEndpoint::secure(self.watch_url)?;
        if let Some((pending, Some(_))) = self.resume(CredentialKind::Agent)? {
            if !self.dir(CredentialKind::Agent).join("current").is_symlink() {
                pending.activate()?;
            }
            return Ok(());
        }
        if self.current(CredentialKind::Agent)?.is_some() {
            return Ok(());
        }
        let token = self.token()?;
        let endpoint = ParsedEndpoint::secure(self.enroll_url)?;
        let tls = build_server_auth_client_config(self.ca()?.as_deref())?;
        let exchange = Exchange {
            endpoint: &endpoint,
            tls,
            kind: CredentialKind::Agent,
            bootstrap: Some(token),
        };
        let (request, _) = tokio::time::timeout(TIMEOUT, self.issue(&exchange)).await??;
        request.activate()?;
        Ok(())
    }

    #[doc = "Reuse the node's verified mesh identity offline or request a new one."]
    #[doc = "# Errors"]
    #[doc = "Fails on corrupt credentials, a mismatched principal or an unauthorized request."]
    pub async fn mesh_identity(&self) -> Result<Credentials, Error> {
        if self.role != NodeRole::Edge {
            return Err(Error::Protocol(
                "mesh identity requires an Edge registration",
            ));
        }
        let unfinished = match self.resume(CredentialKind::MeshPeer)? {
            Some((request, Some(staged))) => {
                request.activate()?;
                return Ok(staged);
            }
            Some((_, None)) => true,
            None => false,
        };
        if let Some(mut current) = self.current(CredentialKind::MeshPeer)? {
            if unfinished
                || self
                    .current(CredentialKind::Agent)?
                    .is_some_and(|agent| agent.roots != current.roots)
            {
                current.renew_at = 0;
            }
            return Ok(current);
        }
        self.ensure().await?;
        self.renew_mesh().await
    }

    #[doc = "Request a peer certificate with a separate node-owned key over WatchHub mTLS."]
    #[doc = "# Errors"]
    #[doc = "Fails if the Edge registration, CSR or authenticated exchange is invalid."]
    pub async fn renew_mesh(&self) -> Result<Credentials, Error> {
        let agent = self
            .current(CredentialKind::Agent)?
            .ok_or(Error::MissingJoinToken)?;
        let endpoint = ParsedEndpoint::secure(self.watch_url)?;
        let exchange = Exchange {
            endpoint: &endpoint,
            tls: tls::mtls(&agent, self.ca()?.as_deref())?,
            kind: CredentialKind::MeshPeer,
            bootstrap: None,
        };
        let (request, credentials) = tokio::time::timeout(TIMEOUT, self.issue(&exchange)).await??;
        request.activate()?;
        Ok(credentials)
    }

    async fn issue(&self, exchange: &Exchange<'_>) -> Result<(Enrollment, Credentials), Error> {
        let kind = exchange.kind;
        let request = match self.resume(kind)? {
            Some((pending, Some(staged))) => return Ok((pending, staged)),
            Some((pending, None)) => pending,
            None => {
                let id = kind.identity(self.node_id, exchange.json(None).await?)?;
                Enrollment::prepare(&self.dir(kind), &id)?
            }
        };
        let node = NodeCsr {
            node_id: self.node_id.clone(),
            role: self.role,
            operation: request.operation().to_owned(),
            csr_pem: request.csr().to_owned(),
        };
        let payload = match &exchange.bootstrap {
            Some(token) => serde_json::to_vec(&EnrollRequest {
                request: node,
                join_token: token.clone(),
            })?,
            None => serde_json::to_vec(&node)?,
        };
        let issued: EnrollResponse = exchange.json(Some(payload)).await?;
        let chain = Chain::from_pem(issued.node_cert_pem)?;
        if issued.operation != request.operation()
            || issued.not_after_unix != chain.info()?.not_after
        {
            return Err(Error::Protocol(
                "certificate receipt does not match the pending request",
            ));
        }
        match request.stage(chain, &issued.cluster_ca_pem) {
            Ok(staged) => Ok((request, staged)),
            Err(zilliax::Error::Expired) => {
                request.discard()?;
                Err(zilliax::Error::Expired.into())
            }
            Err(err) => Err(err.into()),
        }
    }
}

struct Driver(tokio::task::JoinHandle<Result<(), hyper::Error>>);

impl Drop for Driver {
    fn drop(&mut self) {
        self.0.abort();
    }
}

struct Exchange<'a> {
    endpoint: &'a ParsedEndpoint,
    tls: Arc<ClientConfig>,
    kind: CredentialKind,
    bootstrap: Option<SecretText>,
}

impl Exchange<'_> {
    async fn json<T: DeserializeOwned>(&self, payload: Option<Vec<u8>>) -> Result<T, Error> {
        let tls = TokioIo::new(self.endpoint.connect(Arc::clone(&self.tls)).await?);
        let request = Request::builder()
            .method(if payload.is_some() {
                Method::POST
            } else {
                Method::GET
            })
            .uri(if self.bootstrap.is_some() {
                EnrollRequest::PATH
            } else if self.kind == CredentialKind::MeshPeer {
                NodeCsr::MESH_PATH
            } else {
                NodeCsr::ROTATE_PATH
            })
            .header(HOST, &self.endpoint.host_header)
            .header(CONTENT_TYPE, "application/json")
            .body(Full::new(Bytes::from(payload.unwrap_or_default())))?;
        let _driver;
        let response = if self.bootstrap.is_some() {
            let (mut sender, driver) = http1::handshake(tls).await?;
            _driver = Driver(tokio::spawn(driver));
            sender.send_request(request).await?
        } else {
            let (mut sender, driver) = http2::handshake(TokioExecutor::new(), tls).await?;
            _driver = Driver(tokio::spawn(driver));
            sender.send_request(request).await?
        };
        if response.status() != StatusCode::OK {
            return Err(Error::Rejected(response.status()));
        }
        let bytes = Limited::new(response.into_body(), 128 * 1024)
            .collect()
            .await
            .map_err(|_| Error::Protocol("unreadable or oversized certificate response"))?
            .to_bytes();
        Ok(serde_json::from_slice(&bytes)?)
    }
}

#[doc = "Persist a private snapshot or key by atomic rename in its own directory."]
#[doc = "# Errors"]
#[doc = "Reports write, rename and durability failures."]
pub fn write_atomic(path: &Path, data: &[u8], sync_dir: bool) -> std::io::Result<()> {
    use std::io::Write as _;
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)?;
    let mut file = tempfile::NamedTempFile::new_in(parent)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        file.as_file()
            .set_permissions(fs::Permissions::from_mode(0o600))?;
    }
    file.write_all(data)?;
    file.as_file().sync_all()?;
    file.persist(path)?;
    if sync_dir {
        fs::File::open(parent)?.sync_all()?;
    }
    Ok(())
}

#[doc = "Encode a digest or random suffix with lowercase hexadecimal digits."]
#[must_use]
pub fn bytes_to_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(char::from(HEX[usize::from(b >> 4)]));
        out.push(char::from(HEX[usize::from(b & 0x0f)]));
    }
    out
}
