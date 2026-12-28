#![doc = "Node-local registration and authenticated WatchHub streams."]

mod tls;
mod watch;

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
use zilliax::{Chain, Credentials, Enrollment, Identity, Profile};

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
    fn dir(&self) -> PathBuf {
        self.state_dir.join("identity")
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

    fn validate(&self, identity: &Identity) -> Result<(), Error> {
        if identity.profile != Profile::Client
            || identity.uri.as_deref() != Some(self.node_id.identity_uri().as_str())
        {
            return Err(Error::Protocol("credential belongs to a different node"));
        }
        Ok(())
    }

    #[doc = "Load a local credential or resume the exact bootstrap request after an interruption."]
    #[doc = "# Errors"]
    #[doc = "Rejects invalid stored credentials, transport failures and unauthorized enrollment."]
    pub async fn ensure(&self) -> Result<(), Error> {
        ParsedEndpoint::secure(self.watch_url)?;
        if let Some(pending) = Enrollment::resume(&self.dir())?
            && pending.staged()?.is_some()
        {
            self.validate(pending.identity())?;
            if !self.dir().join("current").is_symlink() {
                pending.activate()?;
            }
            return Ok(());
        }
        if let Some(current) = Credentials::current(&self.dir())? {
            return self.validate(&current.identity);
        }
        let token = self.token()?;
        let endpoint = ParsedEndpoint::secure(self.enroll_url)?;
        let tls = build_server_auth_client_config(self.ca()?.as_deref())?;
        let exchange = Exchange {
            endpoint: &endpoint,
            tls,
            bootstrap: Some(token),
        };
        let (request, _) = tokio::time::timeout(TIMEOUT, self.issue(&exchange)).await??;
        request.activate()?;
        Ok(())
    }

    async fn issue(&self, exchange: &Exchange<'_>) -> Result<(Enrollment, Credentials), Error> {
        let request = if let Some(pending) = Enrollment::resume(&self.dir())? {
            self.validate(pending.identity())?;
            pending
        } else {
            let mut id = Identity::new(Profile::Client).with_uri(self.node_id.identity_uri())?;
            id.algorithm = exchange.json(None).await?;
            Enrollment::prepare(&self.dir(), &id)?
        };
        if let Some(staged) = request.staged()? {
            return Ok((request, staged));
        }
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
        let staged = request.stage(chain, &issued.cluster_ca_pem)?;
        Ok((request, staged))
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
                "/hub/v1/enroll"
            } else {
                "/hub/v1/rotate"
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
