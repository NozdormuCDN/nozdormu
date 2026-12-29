use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use nozdormu_node::{CredentialKind, MESH_SERVER_NAME};
use nozdormu_proto::NodeId;
use quinn::crypto::rustls::{QuicClientConfig, QuicServerConfig};
use quinn::{ClientConfig, Connection, ServerConfig, VarInt};
use rustls::client::{WebPkiServerVerifier, danger::ServerCertVerifier as _};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::server::WebPkiClientVerifier;
use rustls::sign::SingleCertAndKey;
use time::OffsetDateTime;
use zilliax::{CertificateInfo, Chain, Trust};

use super::{
    InnerRelayState, MESH_ALPN, MeshError, MeshQuicRelay, MeshRelayTlsConfig,
    build_relay_transport_config,
};

pub(super) struct RelayTls {
    pub server: Arc<ServerConfig>,
    pub client: ClientConfig,
    pub name: String,
    info: CertificateInfo,
}

impl RelayTls {
    pub(super) fn new(node: &NodeId, tls: &MeshRelayTlsConfig) -> Result<Arc<Self>, MeshError> {
        let name = tls.server_name.as_deref().unwrap_or(MESH_SERVER_NAME);
        let expected = ServerName::try_from(name)
            .map_err(|_| MeshError::Config("invalid mesh TLS server name".into()))?;
        let roots = Arc::new(Trust::rustls_roots(&tls.ca_pem)?);
        let provider = nozdormu_proto::tls::provider_for_pqc_strict(tls.pqc_strict);
        let chain = Chain::from_pem(&tls.cert_pem)?;
        let info = chain.client_info(OffsetDateTime::now_utc())?;
        let key = chain.certified_key(&tls.key_pem, &provider)?;
        let (leaf, issuers) = key
            .cert
            .split_first()
            .ok_or_else(|| MeshError::Config("missing mesh leaf".into()))?;
        if &CredentialKind::MeshPeer.authenticated_node(leaf)? != node {
            return Err(MeshError::Config(
                "mesh certificate belongs to a different node".into(),
            ));
        }
        let clients = WebPkiClientVerifier::builder_with_provider(roots.clone(), provider.clone())
            .build()
            .map_err(|e| MeshError::Config(e.to_string()))?;
        let servers = WebPkiServerVerifier::builder_with_provider(roots, provider.clone())
            .build()
            .map_err(|e| MeshError::Config(e.to_string()))?;
        let now = UnixTime::now();
        clients.verify_client_cert(leaf, issuers, now)?;
        servers.verify_server_cert(leaf, issuers, &expected, &[], now)?;
        let identity = Arc::new(SingleCertAndKey::from(key));
        let mut server = rustls::ServerConfig::builder_with_provider(provider.clone())
            .with_protocol_versions(&[&rustls::version::TLS13])?
            .with_client_cert_verifier(clients)
            .with_cert_resolver(identity.clone());
        server.alpn_protocols = vec![MESH_ALPN.to_vec()];
        let mut client = rustls::ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])?
            .with_webpki_verifier(servers)
            .with_client_cert_resolver(identity);
        client.alpn_protocols = vec![MESH_ALPN.to_vec()];
        let server =
            QuicServerConfig::try_from(server).map_err(|e| MeshError::Quic(e.to_string()))?;
        let client =
            QuicClientConfig::try_from(client).map_err(|e| MeshError::Quic(e.to_string()))?;
        let mut server = ServerConfig::with_crypto(Arc::new(server));
        server.transport_config(build_relay_transport_config(None));
        Ok(Arc::new(Self {
            server: Arc::new(server),
            client: ClientConfig::new(Arc::new(client)),
            name: name.to_owned(),
            info,
        }))
    }
}

impl MeshRelayTlsConfig {
    #[doc = "Check the local node, trust chain, server name and both TLS roles offline."]
    #[doc = "# Errors"]
    #[doc = "Rejects identities unsuitable for this mesh node."]
    pub fn validate(&self, node: &NodeId) -> Result<(), MeshError> {
        RelayTls::new(node, self).map(drop)
    }
}

impl MeshQuicRelay {
    #[doc = "Identity used by new inbound and outbound QUIC connections."]
    #[must_use]
    pub fn certificate(&self) -> CertificateInfo {
        self.inner.tls.borrow().info.clone()
    }

    #[doc = "Validate both QUIC roles before replacing their shared credential generation."]
    #[doc = "# Errors"]
    #[doc = "Leaves the active generation in place on invalid trust, key or subject."]
    pub fn reload_tls(&self, tls: &MeshRelayTlsConfig) -> Result<(), MeshError> {
        let next = RelayTls::new(&self.inner.local_node_id, tls)?;
        self.inner.tls.send_modify(|active| {
            self.inner
                .endpoint
                .set_server_config(Some((*next.server).clone()));
            *active = next;
        });
        Ok(())
    }
}

pub(super) struct Peer {
    pub node: NodeId,
    fingerprint: String,
    target: Option<SocketAddr>,
    expires: i64,
    local: Arc<RelayTls>,
}

impl Peer {
    pub(super) fn authenticate(
        state: &InnerRelayState,
        local: Arc<RelayTls>,
        connection: &Connection,
        target: Option<(&NodeId, SocketAddr)>,
    ) -> Result<Arc<Self>, MeshError> {
        let chain = connection
            .peer_identity()
            .and_then(|identity| identity.downcast::<Vec<CertificateDer<'static>>>().ok())
            .ok_or_else(|| MeshError::Quic("missing authenticated mesh peer identity".into()))?;
        let leaf = chain
            .first()
            .ok_or_else(|| MeshError::Quic("missing mesh peer certificate".into()))?;
        let node = CredentialKind::MeshPeer.authenticated_node(leaf)?;
        let info = CertificateInfo::from_der(leaf)?;
        let peer = Self {
            node,
            fingerprint: info.fingerprint,
            target: target.map(|(_, addr)| addr),
            expires: local.info.not_after.min(info.not_after),
            local,
        };
        if target.is_some_and(|(expected, _)| expected != &peer.node) || !peer.authorized(state) {
            return Err(MeshError::Quic(
                "mesh peer is outside the authorized roster".into(),
            ));
        }
        Ok(Arc::new(peer))
    }

    pub(super) fn permits_hop(&self, state: &InnerRelayState, visited: &[String]) -> bool {
        visited.last().map(String::as_str) == Some(self.node.as_str()) && self.authorized(state)
    }

    pub(super) fn authorized(&self, state: &InnerRelayState) -> bool {
        Arc::ptr_eq(&self.local, &state.tls.borrow())
            && self.expires > OffsetDateTime::now_utc().unix_timestamp()
            && state
                .engine
                .authorizes_peer(&self.node, &self.fingerprint, self.target)
    }

    pub(super) async fn watch(&self, state: &InnerRelayState, connection: &Connection) {
        let mut generations = state.tls.subscribe();
        let mut roster = state.engine.roster_changes();
        let remaining = self
            .expires
            .saturating_sub(OffsetDateTime::now_utc().unix_timestamp());
        let expiry = tokio::time::sleep(Duration::from_secs(
            u64::try_from(remaining).unwrap_or_default(),
        ));
        tokio::pin!(expiry);
        while self.authorized(state) {
            tokio::select! {
                _ = connection.closed() => return,
                () = &mut expiry => break,
                _ = generations.changed() => break,
                _ = roster.changed() => {}
            }
        }
        connection.close(VarInt::from_u32(1), b"mesh authorization changed");
    }
}
