#![allow(clippy::unwrap_used, clippy::expect_used, clippy::too_many_lines)]
//! Gate 2 Challenger empirical probes for `nozdormu-edge-upstream`:
//! - Dynamic `pqc_strict` reload (`false -> true -> false`) invalidates cached H2 multiplexed
//!   and H1 LIFO idle connections and immediately enforces the updated TLS `CryptoProvider`
//! - Both `UpstreamPoolManager::reload` and `UpstreamPoolManager::upsert_pool` (cluster delta
//!   path) enforce the new `pqc_strict` setting without leaking stale permissive connections

use std::convert::Infallible;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use bytes::Bytes;
use http::{Request, Response, StatusCode};
use http_body_util::{BodyExt as _, Full};
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto;
use nozdormu_edge_upstream::{
    SendOptions, UpstreamError, UpstreamPool, UpstreamPoolManager, empty_body,
};
use nozdormu_proto::tls::CLASSICAL_KX_GROUPS;
use nozdormu_proto::{
    EdgeOriginMtls, EdgeUpstreamPoolConfig, HealthCheckConfig, LbPolicy, SecretText,
    UpstreamEndpoint, UpstreamPoolId,
};
use rcgen::{
    BasicConstraints, CertificateParams, CertifiedIssuer, DistinguishedName,
    ExtendedKeyUsagePurpose, IsCa, KeyPair, KeyUsagePurpose,
};
use rustls::ServerConfig;
use rustls::crypto::aws_lc_rs;
use rustls::pki_types::pem::PemObject as _;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;

async fn spawn_classical_tls_origin() -> (std::net::SocketAddr, String, Arc<AtomicUsize>) {
    let mut ca_params = CertificateParams::default();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params.distinguished_name = DistinguishedName::new();
    let ca_key = KeyPair::generate().unwrap();
    let ca_issuer = CertifiedIssuer::self_signed(ca_params, ca_key).unwrap();

    let mut srv_params = CertificateParams::new(vec!["origin.internal".to_owned()]).unwrap();
    srv_params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    srv_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    let srv_key = KeyPair::generate().unwrap();
    let srv_cert = srv_params.signed_by(&srv_key, &ca_issuer).unwrap();

    let srv_chain: Vec<CertificateDer<'static>> =
        CertificateDer::pem_slice_iter(srv_cert.pem().as_bytes())
            .map(|r| r.unwrap())
            .collect();
    let srv_priv = PrivateKeyDer::from_pem_slice(srv_key.serialize_pem().as_bytes()).unwrap();

    let mut cls_provider = aws_lc_rs::default_provider();
    cls_provider.kx_groups = CLASSICAL_KX_GROUPS.to_vec();
    let mut tls_cfg = ServerConfig::builder_with_provider(Arc::new(cls_provider))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(srv_chain, srv_priv)
        .unwrap();
    tls_cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let acceptor = TlsAcceptor::from(Arc::new(tls_cfg));
    let tls_accepts = Arc::new(AtomicUsize::new(0));
    let tls_accepts_srv = Arc::clone(&tls_accepts);

    tokio::spawn(async move {
        let server = auto::Builder::new(TokioExecutor::new());
        while let Ok((tcp, _)) = listener.accept().await {
            let acceptor = acceptor.clone();
            let server = server.clone();
            let tls_accepts_srv = Arc::clone(&tls_accepts_srv);
            tokio::spawn(async move {
                if let Ok(tls) = acceptor.accept(tcp).await {
                    tls_accepts_srv.fetch_add(1, Ordering::SeqCst);
                    let svc = service_fn(|_req| async {
                        Ok::<_, Infallible>(
                            Response::builder()
                                .status(StatusCode::OK)
                                .body(Full::new(Bytes::from_static(b"classical-origin-ok")))
                                .unwrap(),
                        )
                    });
                    let _ = server.serve_connection(TokioIo::new(tls), svc).await;
                }
            });
        }
    });

    (addr, ca_issuer.pem(), tls_accepts)
}

fn make_pool_cfg(
    id: &str,
    addr: std::net::SocketAddr,
    ca_pem: &str,
    pqc_strict: bool,
) -> EdgeUpstreamPoolConfig {
    let dummy_key = KeyPair::generate().unwrap();
    let dummy_cert = CertificateParams::new(vec!["unused.local".to_owned()])
        .unwrap()
        .self_signed(&dummy_key)
        .unwrap();
    EdgeUpstreamPoolConfig {
        id: UpstreamPoolId::new(id),
        endpoints: vec![UpstreamEndpoint {
            addr: addr.to_string(),
            weight: 1,
            tls: true,
        }],
        lb_policy: LbPolicy::P2cEwma,
        health_check: HealthCheckConfig {
            enabled: false,
            ..Default::default()
        },
        origin_sni: Some("origin.internal".to_owned()),
        origin_mtls: Some(EdgeOriginMtls {
            client_cert_pem: dummy_cert.pem(),
            client_key_pem: SecretText::new(dummy_key.serialize_pem()),
            ca_pem: Some(ca_pem.to_owned()),
        }),
        pqc_strict,
    }
}

#[tokio::test]
async fn upstream_pqc_strict_reload_false_true_false_does_not_reuse_cached_h2_or_h1_conns() {
    let (origin_addr, ca_pem, tls_accepts) = spawn_classical_tls_origin().await;
    let pool_id = UpstreamPoolId::new("dynamic-pqc-pool");
    let mgr = UpstreamPoolManager::from_configs(&[make_pool_cfg(
        "dynamic-pqc-pool",
        origin_addr,
        &ca_pem,
        false,
    )])
    .unwrap();

    // Phase 1 (pqc_strict = false): prime BOTH cached H2 multiplexed conn and H1 LIFO idle conn
    for _ in 0..2 {
        let resp = mgr
            .send_request(
                &pool_id,
                "k",
                Request::builder().uri("/h2").body(empty_body()).unwrap(),
                SendOptions::default(),
            )
            .await
            .expect("H2 under pqc_strict=false");
        assert!(resp.is_h2);
        let body = resp
            .response
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes();
        assert_eq!(body.as_ref(), b"classical-origin-ok");
    }
    assert_eq!(
        tls_accepts.load(Ordering::SeqCst),
        1,
        "2nd H2 request should have reused cached H2 connection"
    );

    for _ in 0..2 {
        let resp = mgr
            .send_request(
                &pool_id,
                "k",
                Request::builder().uri("/h1").body(empty_body()).unwrap(),
                SendOptions {
                    force_h1: true,
                    connect_timeout: None,
                },
            )
            .await
            .expect("H1 under pqc_strict=false");
        assert!(!resp.is_h2);
        let body = resp
            .response
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes();
        assert_eq!(body.as_ref(), b"classical-origin-ok");
    }
    assert_eq!(
        tls_accepts.load(Ordering::SeqCst),
        2,
        "2nd H1 request should have reused cached H1 idle connection"
    );

    // Phase 2 (reload -> pqc_strict = true): cached H2 & H1 conns MUST NOT be reused!
    mgr.reload(&[make_pool_cfg(
        "dynamic-pqc-pool",
        origin_addr,
        &ca_pem,
        true,
    )])
    .unwrap();

    let h2_err = mgr
        .send_request(
            &pool_id,
            "k",
            Request::builder()
                .uri("/h2-strict")
                .body(empty_body())
                .unwrap(),
            SendOptions::default(),
        )
        .await
        .unwrap_err();
    assert!(
        !matches!(h2_err, UpstreamError::NoHealthyEndpoints(_)),
        "reloaded pqc_strict=true must fail TLS handshake instead of reusing H2 conn; got {h2_err:?}"
    );

    let h1_err = mgr
        .send_request(
            &pool_id,
            "k",
            Request::builder()
                .uri("/h1-strict")
                .body(empty_body())
                .unwrap(),
            SendOptions {
                force_h1: true,
                connect_timeout: None,
            },
        )
        .await
        .unwrap_err();
    assert!(
        !matches!(h1_err, UpstreamError::NoHealthyEndpoints(_)),
        "reloaded pqc_strict=true must fail TLS handshake instead of reusing H1 conn; got {h1_err:?}"
    );
    assert_eq!(
        tls_accepts.load(Ordering::SeqCst),
        2,
        "failed strict handshakes must not succeed on origin"
    );

    // Phase 3 (reload -> pqc_strict = false): classical origin succeeds again on fresh H2 & H1 conns
    mgr.reload(&[make_pool_cfg(
        "dynamic-pqc-pool",
        origin_addr,
        &ca_pem,
        false,
    )])
    .unwrap();

    let r_h2 = mgr
        .send_request(
            &pool_id,
            "k",
            Request::builder()
                .uri("/h2-restored")
                .body(empty_body())
                .unwrap(),
            SendOptions::default(),
        )
        .await
        .expect("H2 restored after reload pqc_strict=false");
    assert!(r_h2.is_h2);
    let _ = r_h2.response.into_body().collect().await.unwrap();

    let r_h1 = mgr
        .send_request(
            &pool_id,
            "k",
            Request::builder()
                .uri("/h1-restored")
                .body(empty_body())
                .unwrap(),
            SendOptions {
                force_h1: true,
                connect_timeout: None,
            },
        )
        .await
        .expect("H1 restored after reload pqc_strict=false");
    assert!(!r_h1.is_h2);
    let _ = r_h1.response.into_body().collect().await.unwrap();
    assert_eq!(tls_accepts.load(Ordering::SeqCst), 4);

    // Phase 4: Verify delta-style `upsert_pool` (false -> true -> false) also enforces immediately
    mgr.upsert_pool(Arc::new(
        UpstreamPool::from_config(&make_pool_cfg(
            "dynamic-pqc-pool",
            origin_addr,
            &ca_pem,
            true,
        ))
        .unwrap(),
    ));
    assert!(
        mgr.send_request(
            &pool_id,
            "k",
            Request::builder()
                .uri("/upsert-strict")
                .body(empty_body())
                .unwrap(),
            SendOptions::default(),
        )
        .await
        .is_err(),
        "upsert_pool(pqc_strict=true) must invalidate cached H2 conn"
    );

    mgr.upsert_pool(Arc::new(
        UpstreamPool::from_config(&make_pool_cfg(
            "dynamic-pqc-pool",
            origin_addr,
            &ca_pem,
            false,
        ))
        .unwrap(),
    ));
    let r_ok = mgr
        .send_request(
            &pool_id,
            "k",
            Request::builder()
                .uri("/upsert-perm")
                .body(empty_body())
                .unwrap(),
            SendOptions::default(),
        )
        .await
        .expect("upsert_pool(pqc_strict=false) restores access");
    let _ = r_ok.response.into_body().collect().await.unwrap();
}
