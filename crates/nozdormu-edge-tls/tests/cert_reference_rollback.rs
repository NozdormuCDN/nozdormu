//! Same-name certificate rotation and rollback across in-flight application responses.
use std::sync::Arc;

use nozdormu_edge_tls::{CertRoutingTable, SniCertRouter};
use nozdormu_proto::tls::pqc_priority_provider;
use rcgen::{
    BasicConstraints, CertificateParams, CertifiedIssuer, DnType, IsCa, KeyPair, KeyUsagePurpose,
};
use rustls::{ClientConfig, HandshakeKind, RootCertStore, ServerConfig, sign::CertifiedKey};
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream, duplex};
use tokio_rustls::{TlsAcceptor, TlsConnector, client, server};

const HOST: &str = "rotation.example.test";
type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

fn issue(root: &CertifiedIssuer<'_, KeyPair>) -> Result<Arc<CertifiedKey>> {
    let key = KeyPair::generate()?;
    let cert = CertificateParams::new(vec![HOST.into()])?.signed_by(&key, root)?;
    let identity = CertifiedKey::from_der(
        vec![cert.der().clone()],
        key.into(),
        &pqc_priority_provider(),
    )?;
    identity.keys_match()?;
    Ok(Arc::new(identity))
}

fn table(identity: &Arc<CertifiedKey>) -> CertRoutingTable {
    let mut routes = CertRoutingTable::new();
    routes.insert_exact(HOST, Arc::clone(identity));
    routes
}

// The router exposes an unconditional swap. Idempotence belongs to the restoring caller.
fn restore(router: &SniCertRouter, original: &Arc<CertifiedKey>) -> bool {
    if router
        .resolve_host(HOST)
        .is_some_and(|key| Arc::ptr_eq(&key, original))
    {
        return false;
    }
    router.reload(table(original));
    true
}

async fn connect(
    router: &SniCertRouter,
    acceptor: &TlsAcceptor,
    connector: &TlsConnector,
    expected: &Arc<CertifiedKey>,
) -> Result<(
    client::TlsStream<DuplexStream>,
    server::TlsStream<DuplexStream>,
)> {
    assert!(
        router
            .resolve_host(HOST)
            .is_some_and(|key| Arc::ptr_eq(&key, expected))
    );
    let (client, server) = duplex(64 * 1024);
    let (client, server) = tokio::try_join!(
        connector.connect(HOST.try_into()?, client),
        acceptor.accept(server)
    )?;
    let session = client.get_ref().1;
    assert_eq!(session.handshake_kind(), Some(HandshakeKind::Full));
    assert_eq!(session.peer_certificates(), Some(expected.cert.as_slice()));
    Ok((client, server))
}

#[expect(clippy::print_stdout, reason = "Emit only aggregate stage counters")]
#[tokio::test]
async fn in_flight_response_survives_cert_rotation_and_rollback() -> Result<()> {
    let mut ca = CertificateParams::default();
    ca.distinguished_name
        .push(DnType::CommonName, "Temporary test root");
    ca.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca.key_usages = vec![KeyUsagePurpose::KeyCertSign];
    let root = CertifiedIssuer::self_signed(ca, KeyPair::generate()?)?;
    let (a, b) = (issue(&root)?, issue(&root)?);
    assert_ne!(a.cert, b.cert);
    let mut roots = RootCertStore::empty();
    roots.add(root.der().clone())?;
    let mut client = ClientConfig::builder_with_provider(pqc_priority_provider())
        .with_safe_default_protocol_versions()?
        .with_root_certificates(roots)
        .with_no_client_auth();
    client.resumption = rustls::client::Resumption::disabled();
    let connector = TlsConnector::from(Arc::new(client));
    let router = Arc::new(SniCertRouter::with_table(table(&a)));
    let server = ServerConfig::builder_with_provider(pqc_priority_provider())
        .with_safe_default_protocol_versions()?
        .with_no_client_auth()
        .with_cert_resolver(router.clone());
    let acceptor = TlsAcceptor::from(Arc::new(server));

    for (stage, before, after) in [("rotate", &a, &b), ("restore", &b, &a)] {
        let (mut old, mut sender) = connect(&router, &acceptor, &connector, before).await?;
        let response = format!("synthetic-{stage}-response");
        let (prefix, suffix) = response.as_bytes().split_at(13);
        sender.write_all(prefix).await?;
        sender.flush().await?;
        let mut received = vec![0; prefix.len()];
        old.read_exact(&mut received).await?;
        assert_eq!(received, prefix);

        if Arc::ptr_eq(after, &a) {
            assert!(restore(&router, &a));
        } else {
            router.reload(table(&b));
        }
        let (mut fresh, mut new_sender) = connect(&router, &acceptor, &connector, after).await?;
        new_sender.write_all(b"ready").await?;
        new_sender.shutdown().await?;
        let mut reply = Vec::new();
        fresh.read_to_end(&mut reply).await?;
        assert_eq!(reply, b"ready");

        sender.write_all(suffix).await?;
        sender.shutdown().await?;
        old.read_to_end(&mut received).await?;
        assert_eq!(received, response.as_bytes());
        assert_eq!(
            old.get_ref().1.peer_certificates(),
            Some(before.cert.as_slice())
        );
        println!(
            "{stage} prefix={} suffix={} total={} fresh={} full=2 swaps=1",
            prefix.len(),
            suffix.len(),
            received.len(),
            reply.len()
        );
    }
    assert!(!restore(&router, &a));
    let _recheck = connect(&router, &acceptor, &connector, &a).await?;
    println!("repeat_restore full=1 swaps=0");
    Ok(())
}
