//! Unit tests covering domain/edge/hub round-trips, length-prefixed postcard framing,
//! streaming multi-frame decode, secret redaction, and oversized/malformed frame rejection.

use std::net::{Ipv4Addr, Ipv6Addr};

use bytes::{BufMut, BytesMut};
use nozdormu_proto::{
    ApiTokenDto, ApiTokenRole, CachePolicyConfig, CertId, CertSource, CertificateBundleDto,
    ChallengeOp, CompressionConfig, CtrlToDnsFrame, CtrlToEdgeFrame, Dns01ChallengeLease,
    Dns01ChallengeOp, DnsClusterSnapshot, DnsConfigDeltaOp, DnsRecordConfig, DnsRecordData,
    DnsRecordId, DnsRevisionEvent, DnsToCtrlFrame, DnsZoneConfig, DnsZoneId, DnssecKeyMaterial,
    EdgeCertificateBundle, EdgeClusterSnapshot, EdgeConfigDeltaOp, EdgeDnssecKeyMaterial,
    EdgeOriginMtls, EdgeRevisionEvent, EdgeRuleAction, EdgeRuleConfig, EdgeSiteConfig,
    EdgeToCtrlFrame, EdgeUpstreamPoolConfig, EdgeUrlAuthConfig, EncryptedOriginMtls, EnrollRequest,
    EnrollResponse, FRAME_HEADER_BYTES, GeoOverrideRule, GslbEndpoint, GslbEndpointHealth,
    GslbHealthSnapshot, GslbPoolConfig, GslbPoolId, HealthCheckConfig, IpAclConfig, JoinTokenInfo,
    LbPolicy, NodeId, NodeStatusDto, PrefetchRequest, ProtoError, PurgeKind, PurgeMode,
    PurgeRequest, RateLimitConfig, RateLimitKey, Revision, SealedBlob, SecretBytes, SecretText,
    SiteConfig, SiteId, SiteMetricsSummary, SiteWafBinding, TenantConfig, TenantId,
    UpstreamEndpoint, UpstreamPoolConfig, UpstreamPoolId, UrlAuthConfig, UrlAuthMode, WafMode,
    WafProfileConfig, WafProfileId, canonicalize_origin, decode_frame, decode_frame_with_limit,
    encode_frame, encode_frame_into, encode_frame_with_limit, try_decode_frame,
};

fn sample_edge_site() -> EdgeSiteConfig {
    EdgeSiteConfig {
        automatic_https: std::collections::BTreeMap::new(),
        id: SiteId::new("site-1"),
        tenant_id: TenantId::new("tenant-a"),
        hosts: vec![
            "cdn.example.com".to_owned(),
            "*.static.example.com".to_owned(),
        ],
        upstream_pool: UpstreamPoolId::new("pool-origin"),
        origin_shield: Some(UpstreamPoolId::new("pool-shield")),
        cache_policy: CachePolicyConfig {
            enabled: true,
            default_ttl_secs: 300,
            swr_secs: 60,
            sie_secs: 120,
            respect_vary: true,
            vary_headers: vec!["Accept-Encoding".to_owned()],
            bypass_cookies: vec!["session_id".to_owned()],
            max_object_bytes: 16 * 1024 * 1024,
        },
        rules: vec![
            EdgeRuleConfig {
                id: 1,
                priority: 10,
                match_host: Some("cdn.example.com".to_owned()),
                path_regex: "^/v1/(.*)$".to_owned(),
                caseless: false,
                action: EdgeRuleAction::RewritePath {
                    template: "/api/v1/$1".to_owned(),
                },
            },
            EdgeRuleConfig {
                id: 2,
                priority: 20,
                match_host: None,
                path_regex: "^/legacy$".to_owned(),
                caseless: true,
                action: EdgeRuleAction::Redirect {
                    status: 301,
                    location_template: "https://cdn.example.com/modern".to_owned(),
                },
            },
            EdgeRuleConfig {
                id: 3,
                priority: 30,
                match_host: None,
                path_regex: "^/private/.*$".to_owned(),
                caseless: false,
                action: EdgeRuleAction::BypassCache,
            },
        ],
        acl: IpAclConfig {
            allow_cidrs: vec!["10.0.0.0/8".to_owned()],
            deny_cidrs: vec!["10.1.0.0/16".to_owned()],
            default_allow: true,
        },
        rate_limit: Some(RateLimitConfig {
            requests_per_sec: 100,
            burst: 250,
            key_by: RateLimitKey::ClientIp,
        }),
        url_auth: Some(EdgeUrlAuthConfig {
            secret_id: "key-2026".to_owned(),
            secret: SecretText::new("super-secret-hmac-key"),
            ttl_secs: 600,
            param_name: "sig".to_owned(),
            sign_mode: UrlAuthMode::HmacSha256Hex,
        }),
        compression: CompressionConfig::default(),
        waf: SiteWafBinding {
            profile_id: Some(WafProfileId::new("crs-standard")),
            mode: WafMode::On,
            disabled_rule_ids: vec![942_100],
            disabled_rule_ranges: vec![(930_000, 930_999)],
            disabled_tags: vec!["paranoia-level/3".to_owned()],
        },
        h3_alt_svc: true,
    }
}

fn sample_snapshot() -> EdgeClusterSnapshot {
    let upstream = EdgeUpstreamPoolConfig {
        id: UpstreamPoolId::new("pool-origin"),
        endpoints: vec![UpstreamEndpoint {
            addr: "192.0.2.10:443".to_owned(),
            weight: 10,
            tls: true,
        }],
        lb_policy: LbPolicy::P2cEwma,
        health_check: HealthCheckConfig::default(),
        origin_sni: Some("origin.example.com".to_owned()),
        origin_mtls: Some(EdgeOriginMtls::Mutual {
            client_cert_pem: "-----BEGIN CERTIFICATE-----\nCERT\n-----END CERTIFICATE-----"
                .to_owned(),
            client_key_pem: SecretText::new(
                "-----BEGIN PRIVATE KEY-----\nKEY\n-----END PRIVATE KEY-----",
            ),
            ca_pem: None,
        }),
        pqc_strict: false,
    };

    let waf_profile = WafProfileConfig {
        id: WafProfileId::new("crs-standard"),
        tenant_id: None,
        content_sha256: [0xAB; 32],
        directives_bundle: vec![("crs.conf".to_owned(), b"SecRuleEngine On".to_vec())],
    };

    let cert = EdgeCertificateBundle {
        delivery: None,
        id: CertId::new("cert-1"),
        tenant_id: TenantId::new("tenant-a"),
        subjects: vec!["cdn.example.com".to_owned()],
        chain_pem: "-----BEGIN CERTIFICATE-----\nLEAF\n-----END CERTIFICATE-----".to_owned(),
        key_pem: SecretText::new("-----BEGIN PRIVATE KEY-----\nLEAFKEY\n-----END PRIVATE KEY-----"),
        not_after_unix: 1_900_000_000,
        source: CertSource::Acme,
    };

    let purge = PurgeRequest {
        id: 42,
        site_id: SiteId::new("site-1"),
        kind: PurgeKind::CacheTag("release-42".to_owned()),
        mode: PurgeMode::Expire,
        issued_at_ms: 1_750_000_000_000,
    };

    EdgeClusterSnapshot {
        revision: Revision::new(7),
        sites: vec![sample_edge_site()],
        upstreams: vec![upstream],
        waf_profiles: vec![waf_profile],
        certificates: vec![cert],
        purge_watermarks: vec![purge],
        node_auth_epoch: 3,
    }
}

fn sample_ctrl_frames(snapshot: &EdgeClusterSnapshot) -> Vec<CtrlToEdgeFrame> {
    vec![
        CtrlToEdgeFrame::FullSnapshot(snapshot.clone()),
        CtrlToEdgeFrame::DeltaBatch {
            from_rev: Revision::new(7),
            to_rev: Revision::new(10),
            events: vec![
                EdgeRevisionEvent {
                    revision: Revision::new(8),
                    timestamp_ms: 1_750_000_001_000,
                    op: EdgeConfigDeltaOp::UpsertSite(Box::new(sample_edge_site())),
                },
                EdgeRevisionEvent {
                    revision: Revision::new(9),
                    timestamp_ms: 1_750_000_001_500,
                    op: EdgeConfigDeltaOp::Purge(PurgeRequest {
                        id: 43,
                        site_id: SiteId::new("site-1"),
                        kind: PurgeKind::Prefix("/assets/".to_owned()),
                        mode: PurgeMode::Delete,
                        issued_at_ms: 1_750_000_001_500,
                    }),
                },
                EdgeRevisionEvent {
                    revision: Revision::new(10),
                    timestamp_ms: 1_750_000_002_000,
                    op: EdgeConfigDeltaOp::Prefetch(PrefetchRequest {
                        id: 9,
                        site_id: SiteId::new("site-1"),
                        urls: vec!["https://cdn.example.com/app.js".to_owned()],
                    }),
                },
            ],
        },
        CtrlToEdgeFrame::ChallengeCommand {
            challenge_id: "ch-1".to_owned(),
            op: ChallengeOp::UpsertHttp01 {
                subject: "cdn.example.com".to_owned(),
                token: "tok".to_owned(),
                key_authorization: "tok.thumb".to_owned(),
                ttl_secs: 120,
            },
        },
        CtrlToEdgeFrame::ChallengeCommand {
            challenge_id: "ch-2".to_owned(),
            op: ChallengeOp::UpsertTlsAlpn01 {
                subject: "cdn.example.com".to_owned(),
                token: "tok2".to_owned(),
                key_authorization: "tok2.thumb".to_owned(),
                ttl_secs: 120,
            },
        },
        CtrlToEdgeFrame::ChallengeCommand {
            challenge_id: "ch-1".to_owned(),
            op: ChallengeOp::Remove {
                challenge_id: "ch-1".to_owned(),
            },
        },
        CtrlToEdgeFrame::RenewNodeCert,
        CtrlToEdgeFrame::Pong(99),
        CtrlToEdgeFrame::GatewaySnapshotV3 {
            generation: 7,
            revision: 42,
            payload_json: br#"{"generation":7}"#.to_vec(),
        },
        CtrlToEdgeFrame::EndpointDeltaV3 {
            revision: 43,
            payload_json: br#"{"RemovePool":"p1"}"#.to_vec(),
        },
    ]
}

fn sample_edge_frames(applied_rev: Revision) -> Vec<EdgeToCtrlFrame> {
    vec![
        EdgeToCtrlFrame::Hello {
            node_id: NodeId::new("edge-fra-01"),
            last_seen_rev: Revision::new(6),
            capabilities: vec!["h3".to_owned(), "waf".to_owned()],
        },
        EdgeToCtrlFrame::ChallengeAck {
            challenge_id: "ch-1".to_owned(),
            ok: true,
            error: None,
        },
        EdgeToCtrlFrame::Heartbeat {
            node_id: NodeId::new("edge-fra-01"),
            applied_rev,
            uptime_secs: 500,
            active_conns: 12,
        },
        EdgeToCtrlFrame::MetricsAggregate {
            node_id: NodeId::new("edge-fra-01"),
            window_secs: 10,
            sites: vec![SiteMetricsSummary {
                site_id: SiteId::new("site-1"),
                requests_total: 1000,
                cache_hits: 900,
                cache_misses: 80,
                cache_revalidated: 20,
                bytes_in: 50_000,
                bytes_out: 2_000_000,
                status_2xx: 950,
                status_3xx: 20,
                status_4xx: 25,
                status_5xx: 5,
                waf_blocked: 3,
                waf_detected: 1,
                rate_limited: 2,
                acl_denied: 4,
            }],
        },
        EdgeToCtrlFrame::WafAuditBatch {
            node_id: NodeId::new("edge-fra-01"),
            ocsf_events: vec![br#"{"class_uid":4002}"#.to_vec()],
        },
        EdgeToCtrlFrame::Ping(99),
    ]
}

#[test]
fn tenant_and_rbac_models_json_roundtrip() {
    let tenant = TenantConfig {
        certificates: None,
        id: TenantId::new("tenant-a"),
        name: "Acme Corp".to_owned(),
        enabled: true,
        created_at_ms: 1_750_000_000_000,
    };
    let token = ApiTokenDto {
        id: "tok-1".to_owned(),
        name: "ci-deployer".to_owned(),
        role: ApiTokenRole::TenantOperator,
        tenant_id: Some(TenantId::new("tenant-a")),
        created_at_ms: 1_750_000_000_000,
        expires_at_ms: None,
    };
    let join = JoinTokenInfo {
        role: nozdormu_proto::NodeRole::Dns,
        token_id: "jt-1".to_owned(),
        node_id: Some(NodeId::new("edge-fra-01")),
        created_at_ms: 1_750_000_000_000,
        expires_at_ms: 1_750_000_300_000,
        consumed: false,
    };
    let status = NodeStatusDto {
        certificate_fingerprint: None,
        renewal_requested: false,
        certificate_revoked: false,
        role: nozdormu_proto::NodeRole::Dns,
        node_id: NodeId::new("edge-fra-01"),
        applied_rev: Revision::new(7),
        uptime_secs: 1234,
        active_conns: 88,
        last_seen_ms: 1_750_000_050_000,
        connected: true,
        cert_not_after_unix: Some(1_900_000_000),
        capabilities: vec!["h3".to_owned(), "waf".to_owned()],
    };

    let json =
        serde_json::to_string(&(tenant, token, join, status)).expect("serialize governance tuple");
    let decoded: (TenantConfig, ApiTokenDto, JoinTokenInfo, NodeStatusDto) =
        serde_json::from_str(&json).expect("deserialize governance tuple");
    assert_eq!(decoded.0.id.as_str(), "tenant-a");
    assert_eq!(decoded.3.applied_rev, Revision::new(7));
    assert_eq!(decoded.2.role, nozdormu_proto::NodeRole::Dns);
    assert_eq!(decoded.3.role, decoded.2.role);
    assert_eq!(decoded.2.role.to_string(), "dns");
    assert!("invalid".parse::<nozdormu_proto::NodeRole>().is_err());
}

#[test]
fn site_pool_and_cert_models_json_roundtrip() {
    let site = SiteConfig {
        automatic_https: std::collections::BTreeMap::new(),
        id: SiteId::new("site-1"),
        tenant_id: TenantId::new("tenant-a"),
        hosts: vec!["cdn.example.com".to_owned()],
        upstream_pool: UpstreamPoolId::new("pool-1"),
        origin_shield: None,
        cache_policy: CachePolicyConfig::default(),
        rules: vec![],
        acl: IpAclConfig::default(),
        rate_limit: None,
        url_auth: Some(UrlAuthConfig {
            secret_id: "k1".to_owned(),
            encrypted_secret: SealedBlob {
                key_id: 1,
                nonce: [1; 12],
                ciphertext: vec![1, 2, 3, 4],
                algorithm: None,
                kem_ciphertext: None,
                hkdf_salt: None,
            },
            ttl_secs: 60,
            param_name: "token".to_owned(),
            sign_mode: UrlAuthMode::HmacSha256Base64Url,
        }),
        compression: CompressionConfig::default(),
        waf: SiteWafBinding::default(),
        h3_alt_svc: false,
    };
    let pool = UpstreamPoolConfig {
        id: UpstreamPoolId::new("pool-1"),
        tenant_id: TenantId::new("tenant-a"),
        endpoints: vec![UpstreamEndpoint {
            addr: "203.0.113.5:443".to_owned(),
            weight: 1,
            tls: true,
        }],
        lb_policy: LbPolicy::KetamaHash,
        health_check: HealthCheckConfig::default(),
        origin_sni: None,
        origin_mtls: Some(EncryptedOriginMtls {
            client_cert_pem: "CERT".to_owned(),
            encrypted_client_key: SealedBlob {
                key_id: 1,
                nonce: [2; 12],
                ciphertext: vec![5, 6, 7],
                algorithm: None,
                kem_ciphertext: None,
                hkdf_salt: None,
            },
            ca_pem: None,
        }),
        pqc_strict: false,
    };
    let cert = CertificateBundleDto {
        delivery: None,
        id: CertId::new("cert-1"),
        tenant_id: TenantId::new("tenant-a"),
        subjects: vec!["cdn.example.com".to_owned()],
        chain_pem: "CHAIN".to_owned(),
        encrypted_key: SealedBlob {
            key_id: 1,
            nonce: [3; 12],
            ciphertext: vec![8, 9],
            algorithm: None,
            kem_ciphertext: None,
            hkdf_salt: None,
        },
        not_after_unix: 1_900_000_000,
        source: CertSource::Custom,
    };

    let json = serde_json::to_string(&(site, pool, cert)).expect("serialize resource tuple");
    let decoded: (SiteConfig, UpstreamPoolConfig, CertificateBundleDto) =
        serde_json::from_str(&json).expect("deserialize resource tuple");
    assert_eq!(decoded.0.id.as_str(), "site-1");
    assert_eq!(decoded.1.id.as_str(), "pool-1");
    assert_eq!(decoded.2.id.as_str(), "cert-1");
}

#[test]
fn secrets_and_enrollment_redact_debug_output() {
    let secret = SecretText::new("my-top-secret-key");
    let dbg = format!("{secret:?}");
    assert!(!dbg.contains("my-top-secret-key"));
    assert!(dbg.contains("REDACTED"));

    let req = EnrollRequest {
        request: nozdormu_proto::NodeCsr {
            node_id: NodeId::new("edge-01"),
            role: nozdormu_proto::NodeRole::Edge,
            operation: "renew".into(),
            csr_pem: "REQUEST".into(),
        },
        join_token: SecretText::new("join-token-secret-xyz"),
    };
    let req_dbg = format!("{req:?}");
    assert!(!req_dbg.contains("join-token-secret-xyz"));
    assert!(req_dbg.contains("REDACTED"));

    let resp = EnrollResponse {
        cluster_ca_pem: "CA".to_owned(),
        node_cert_pem: "CERT".to_owned(),
        operation: "renew".into(),
        not_after_unix: 123,
    };
    assert!(
        serde_json::to_value(&resp)
            .unwrap()
            .get("node_key_pem")
            .is_none()
    );

    let req_json = serde_json::to_string(&req).expect("serialize enroll request");
    let req_back: EnrollRequest =
        serde_json::from_str(&req_json).expect("deserialize enroll request");
    assert_eq!(req_back, req);

    let resp_json = serde_json::to_string(&resp).expect("serialize enroll response");
    let resp_back: EnrollResponse =
        serde_json::from_str(&resp_json).expect("deserialize enroll response");
    assert_eq!(resp_back, resp);
}

#[test]
fn ctrl_and_edge_frames_roundtrip_with_postcard_framing() {
    let snapshot = sample_snapshot();
    for frame in &sample_ctrl_frames(&snapshot) {
        let wire = encode_frame(frame).expect("encode CtrlToEdgeFrame");
        let len_prefix = u32::from_be_bytes([wire[0], wire[1], wire[2], wire[3]]) as usize;
        assert_eq!(len_prefix + FRAME_HEADER_BYTES, wire.len());
        let decoded: CtrlToEdgeFrame = decode_frame(&wire).expect("decode CtrlToEdgeFrame");
        assert_eq!(&decoded, frame);
    }

    let edge_frames = sample_edge_frames(snapshot.revision);
    let mut stream_buf = BytesMut::new();
    for frame in &edge_frames {
        encode_frame_into(frame, &mut stream_buf, 1024 * 1024).expect("encode into stream");
    }

    let full = stream_buf.split().freeze();
    let mut rx_buf = BytesMut::new();
    let mut decoded_frames = Vec::new();
    for chunk in full.chunks(7) {
        rx_buf.extend_from_slice(chunk);
        while let Some(frame) =
            try_decode_frame::<EdgeToCtrlFrame>(&mut rx_buf, 1024 * 1024).expect("stream decode")
        {
            decoded_frames.push(frame);
        }
    }
    assert!(rx_buf.is_empty());
    assert_eq!(decoded_frames, edge_frames);
}

#[test]
fn framing_rejects_oversized_truncated_trailing_and_corrupt_inputs() {
    let ping = EdgeToCtrlFrame::Ping(12345);
    let encoded = encode_frame(&ping).expect("encode ping");

    let err = encode_frame_with_limit(&ping, 1).expect_err("limit 1 byte must reject");
    assert!(matches!(err, ProtoError::FrameTooLarge { max: 1, .. }));

    let err = decode_frame_with_limit::<EdgeToCtrlFrame>(&encoded, 1)
        .expect_err("decode limit 1 byte must reject");
    assert!(matches!(err, ProtoError::FrameTooLarge { max: 1, .. }));

    let mut huge_header = BytesMut::new();
    huge_header.put_u32(10_000_000);
    let err = try_decode_frame::<EdgeToCtrlFrame>(&mut huge_header, 1024)
        .expect_err("oversized header must fail immediately");
    assert!(matches!(
        err,
        ProtoError::FrameTooLarge {
            len: 10_000_000,
            max: 1024
        }
    ));

    let err = decode_frame::<EdgeToCtrlFrame>(&encoded[..2]).expect_err("truncated header");
    assert!(matches!(
        err,
        ProtoError::IncompleteFrame {
            needed: 4,
            available: 2
        }
    ));

    let err = decode_frame::<EdgeToCtrlFrame>(&encoded[..encoded.len() - 1])
        .expect_err("truncated payload");
    assert!(matches!(err, ProtoError::IncompleteFrame { .. }));

    let mut with_trailing = encoded.clone();
    with_trailing.extend_from_slice(&[0xAA, 0xBB]);
    let err = decode_frame::<EdgeToCtrlFrame>(&with_trailing).expect_err("trailing bytes");
    assert!(matches!(err, ProtoError::TrailingBytes { remaining: 2 }));

    let mut bad_payload = BytesMut::new();
    bad_payload.put_u32(2);
    bad_payload.put_slice(&[0xFF, 0xFF]);
    let err = decode_frame::<EdgeToCtrlFrame>(&bad_payload).expect_err("corrupt payload");
    assert!(matches!(err, ProtoError::Decode(_)));
}

#[test]
fn sealed_blob_legacy_json_and_pqc_fields_roundtrip() {
    let legacy_json =
        r#"{"key_id":1,"nonce":[1,2,3,4,5,6,7,8,9,10,11,12],"ciphertext":[10,20,30]}"#;
    let decoded_legacy: SealedBlob =
        serde_json::from_str(legacy_json).expect("deserialize legacy SealedBlob");
    assert_eq!(decoded_legacy.key_id, 1);
    assert_eq!(
        decoded_legacy.nonce,
        [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12]
    );
    assert_eq!(decoded_legacy.ciphertext, vec![10, 20, 30]);
    assert_eq!(decoded_legacy.algorithm, None);
    assert_eq!(decoded_legacy.kem_ciphertext, None);
    assert_eq!(decoded_legacy.hkdf_salt, None);

    let reserialized_legacy =
        serde_json::to_string(&decoded_legacy).expect("reserialize legacy SealedBlob");
    assert!(!reserialized_legacy.contains("algorithm"));
    assert!(!reserialized_legacy.contains("kem_ciphertext"));
    assert!(!reserialized_legacy.contains("hkdf_salt"));

    let pqc_blob = SealedBlob {
        key_id: 7,
        nonce: [0xAB; 12],
        ciphertext: vec![0x11, 0x22, 0x33, 0x44],
        algorithm: Some("ml-kem-1024+hkdf-sha384+aes-256-gcm".to_owned()),
        kem_ciphertext: Some(vec![0x55; 1568]),
        hkdf_salt: Some(vec![0x77; 16]),
    };
    let dbg = format!("{pqc_blob:?}");
    assert!(dbg.contains("ciphertext_len: 4"));
    assert!(dbg.contains("kem_ciphertext_len: Some(1568)"));
    assert!(dbg.contains("hkdf_salt_len: Some(16)"));
    assert!(!dbg.contains("171"));
    assert!(!dbg.contains("85"));

    let pqc_json = serde_json::to_string(&pqc_blob).expect("serialize pqc SealedBlob");
    let pqc_back: SealedBlob = serde_json::from_str(&pqc_json).expect("deserialize pqc SealedBlob");
    assert_eq!(pqc_back, pqc_blob);
}

#[test]
fn upstream_pool_pqc_strict_defaults_and_roundtrips() {
    let legacy_pool_json = r#"{
        "id": "pool-legacy",
        "endpoints": [{"addr": "192.0.2.1:443", "weight": 1, "tls": true}],
        "lb_policy": "P2cEwma",
        "health_check": {
            "enabled": true,
            "path": "/healthz",
            "interval_secs": 10,
            "timeout_secs": 3,
            "unhealthy_threshold": 3,
            "healthy_threshold": 2,
            "expected_statuses": [200]
        },
        "origin_sni": null,
        "origin_mtls": null
    }"#;
    let decoded_ctrl: UpstreamPoolConfig =
        serde_json::from_str(legacy_pool_json).expect("deserialize legacy UpstreamPoolConfig");
    assert!(!decoded_ctrl.pqc_strict);

    let decoded_edge: EdgeUpstreamPoolConfig =
        serde_json::from_str(legacy_pool_json).expect("deserialize legacy EdgeUpstreamPoolConfig");
    assert!(!decoded_edge.pqc_strict);

    let strict_edge = EdgeUpstreamPoolConfig {
        pqc_strict: true,
        ..decoded_edge
    };
    let strict_json = serde_json::to_string(&strict_edge).expect("serialize strict edge pool");
    let strict_back: EdgeUpstreamPoolConfig =
        serde_json::from_str(&strict_json).expect("deserialize strict edge pool");
    assert!(strict_back.pqc_strict);
    assert_eq!(strict_back, strict_edge);
}

#[cfg(feature = "tls")]
#[test]
fn pqc_tls_providers_and_kx_groups_match_contract() {
    use nozdormu_proto::tls::{
        CLASSICAL_KX_GROUPS, PQC_KX_GROUPS, PRIORITY_KX_GROUPS, cluster_mtls_provider,
        pqc_priority_provider, pqc_strict_provider, provider_for_pqc_strict,
    };
    use rustls::NamedGroup;
    use rustls::crypto::aws_lc_rs::cipher_suite::TLS13_AES_256_GCM_SHA384;

    let pqc_names: Vec<NamedGroup> = PQC_KX_GROUPS.iter().map(|g| g.name()).collect();
    assert_eq!(
        pqc_names,
        vec![
            NamedGroup::X25519MLKEM768,
            NamedGroup::secp256r1MLKEM768,
            NamedGroup::MLKEM1024,
            NamedGroup::MLKEM768,
        ]
    );

    let classical_names: Vec<NamedGroup> = CLASSICAL_KX_GROUPS.iter().map(|g| g.name()).collect();
    assert_eq!(
        classical_names,
        vec![
            NamedGroup::X25519,
            NamedGroup::secp384r1,
            NamedGroup::secp256r1,
        ]
    );

    let priority_names: Vec<NamedGroup> = PRIORITY_KX_GROUPS.iter().map(|g| g.name()).collect();
    assert_eq!(
        priority_names,
        vec![
            NamedGroup::X25519MLKEM768,
            NamedGroup::secp256r1MLKEM768,
            NamedGroup::MLKEM1024,
            NamedGroup::MLKEM768,
            NamedGroup::X25519,
            NamedGroup::secp384r1,
            NamedGroup::secp256r1,
        ]
    );

    let priority = pqc_priority_provider();
    assert_eq!(
        priority
            .kx_groups
            .iter()
            .map(|g| g.name())
            .collect::<Vec<_>>(),
        priority_names
    );

    let strict = pqc_strict_provider();
    assert_eq!(
        strict
            .kx_groups
            .iter()
            .map(|g| g.name())
            .collect::<Vec<_>>(),
        pqc_names
    );

    assert_eq!(
        provider_for_pqc_strict(false).kx_groups.len(),
        PRIORITY_KX_GROUPS.len()
    );
    assert_eq!(
        provider_for_pqc_strict(true).kx_groups.len(),
        PQC_KX_GROUPS.len()
    );

    let cluster = cluster_mtls_provider();
    assert_eq!(
        cluster
            .kx_groups
            .iter()
            .map(|g| g.name())
            .collect::<Vec<_>>(),
        pqc_names
    );
    assert_eq!(cluster.cipher_suites.len(), 1);
    assert_eq!(cluster.cipher_suites[0], TLS13_AES_256_GCM_SHA384);
}

fn sample_dns_zone() -> DnsZoneConfig {
    DnsZoneConfig {
        id: DnsZoneId::new("zone-1"),
        tenant_id: TenantId::new("tenant-a"),
        origin: "Example.COM.".to_owned(),
        primary_ns: "ns1.example.com".to_owned(),
        admin_mbox: "hostmaster.example.com".to_owned(),
        soa_serial: 2_026_121_501,
        refresh_secs: 3600,
        retry_secs: 600,
        expire_secs: 604_800,
        minimum_ttl_secs: 60,
        ns_records: vec!["ns1.example.com".to_owned(), "ns2.example.com".to_owned()],
        dnssec_enabled: true,
        enabled: true,
    }
}

fn sample_dns_records() -> Vec<DnsRecordConfig> {
    let zone_id = DnsZoneId::new("zone-1");
    let tenant_id = TenantId::new("tenant-a");
    let mut recs = Vec::new();
    let payloads = vec![
        ("a", DnsRecordData::A(Ipv4Addr::new(203, 0, 113, 10))),
        (
            "aaaa",
            DnsRecordData::AAAA(Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 1)),
        ),
        ("www", DnsRecordData::CNAME("edge.example.com".to_owned())),
        (
            "txt",
            DnsRecordData::TXT(vec!["v=spf1 -all".to_owned(), "part2".to_owned()]),
        ),
        ("sub", DnsRecordData::NS("ns1.sub.example.com".to_owned())),
        (
            "@",
            DnsRecordData::MX {
                preference: 10,
                exchange: "mail.example.com".to_owned(),
            },
        ),
        (
            "_sip._tcp",
            DnsRecordData::SRV {
                priority: 10,
                weight: 5,
                port: 5060,
                target: "sip.example.com".to_owned(),
            },
        ),
        (
            "@",
            DnsRecordData::CAA {
                flags: 0,
                tag: "issue".to_owned(),
                value: "letsencrypt.org".to_owned(),
            },
        ),
        (
            "cdn",
            DnsRecordData::HTTPS {
                priority: 1,
                target: ".".to_owned(),
                alpn: vec!["h3".to_owned(), "h2".to_owned()],
                port: Some(443),
                ipv4_hints: vec![Ipv4Addr::new(203, 0, 113, 20)],
                ipv6_hints: vec![Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 20)],
            },
        ),
        (
            "@",
            DnsRecordData::Alias {
                target_name: Some("cdn.example.com".to_owned()),
                gslb_pool_id: Some(GslbPoolId::new("pool-global")),
            },
        ),
        (
            "app",
            DnsRecordData::GslbPool {
                pool_id: GslbPoolId::new("pool-global"),
                synthesize_https: true,
                https_alpn: vec!["h3".to_owned(), "h2".to_owned()],
                https_port: Some(443),
            },
        ),
    ];

    for (idx, (name, data)) in payloads.into_iter().enumerate() {
        recs.push(DnsRecordConfig {
            id: DnsRecordId::new(format!("rec-{idx}")),
            zone_id: zone_id.clone(),
            tenant_id: tenant_id.clone(),
            name: name.to_owned(),
            ttl: 60,
            geo_view: Some("cn-telecom".to_owned()),
            asn_filter: vec![4134, 4837],
            enabled: true,
            data,
        });
    }
    recs
}

fn sample_gslb_pool() -> GslbPoolConfig {
    let (lat_e7, lon_e7) = GslbEndpoint::from_degrees(39.9042, 116.4074);
    GslbPoolConfig {
        id: GslbPoolId::new("pool-global"),
        tenant_id: TenantId::new("tenant-a"),
        endpoints: vec![GslbEndpoint {
            id: "ep-bj-1".to_owned(),
            ipv4: Some(Ipv4Addr::new(203, 0, 113, 30)),
            ipv6: Some(Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 30)),
            node_id: Some(NodeId::new("edge-bj-01")),
            country: Some("CN".to_owned()),
            region: Some("BJ".to_owned()),
            lat_e7,
            lon_e7,
            asns: vec![4134],
            isp_tags: vec!["ct".to_owned()],
            weight: 100,
            max_conns: 10_000,
            probe_port: Some(443),
            probe_tls: true,
            enabled: true,
        }],
        backup_pool_id: Some(GslbPoolId::new("pool-backup")),
        max_answers: 2,
        ttl_secs: 30,
        overload_threshold_bps: 9000,
        error_5xx_threshold_bps: 1000,
        health_check: HealthCheckConfig::default(),
        fail_open: true,
    }
}

fn sample_dns_snapshot() -> DnsClusterSnapshot {
    let zone = sample_dns_zone();
    let pool = sample_gslb_pool();
    let edge_key = EdgeDnssecKeyMaterial {
        key_id: DnssecKeyMaterial::format_key_id(&zone.id, false, 12345),
        zone_id: zone.id.clone(),
        key_tag: 12345,
        algorithm: 13,
        is_ksk: false,
        active: true,
        dnskey_rdata: vec![0x01, 0x00, 0x03, 0x0d, 0xaa, 0xbb],
        private_key_pkcs8_der: SecretBytes::new(vec![0x30, 0x81, 0x87, 0x02, 0x01, 0x00]),
    };
    let geo_override = GeoOverrideRule {
        id: "ovr-1".to_owned(),
        cidr: "203.0.113.0/24".to_owned(),
        country: Some("CN".to_owned()),
        region: Some("SH".to_owned()),
        asn: Some(4837),
        isp_tag: Some("cu".to_owned()),
        lat_e7: Some(312_304_000),
        lon_e7: Some(1_214_737_000),
    };
    let health = GslbHealthSnapshot {
        timestamp_ms: 1_750_000_000_000,
        endpoints: vec![GslbEndpointHealth {
            pool_id: pool.id.clone(),
            endpoint_id: "ep-bj-1".to_owned(),
            node_id: Some(NodeId::new("edge-bj-01")),
            healthy: true,
            active_conns: 150,
            max_conns: 10_000,
            error_5xx_rate_bps: 12,
            rtt_ms: 8,
        }],
    };

    DnsClusterSnapshot {
        revision: Revision::new(42),
        zones: vec![zone],
        records: sample_dns_records(),
        gslb_pools: vec![pool],
        dnssec_keys: vec![edge_key],
        geo_overrides: vec![geo_override],
        health: Some(health),
    }
}

#[test]
fn secret_bytes_redacts_and_zeroizes() {
    use zeroize::Zeroize as _;

    let raw = vec![0xDE, 0xAD, 0xBE, 0xEF, 0x42];
    let mut secret = SecretBytes::new(raw);
    assert_eq!(secret.expose_secret(), &[0xDE, 0xAD, 0xBE, 0xEF, 0x42]);
    assert_eq!(secret.as_slice(), &[0xDE, 0xAD, 0xBE, 0xEF, 0x42]);
    assert_eq!(secret.len(), 5);
    assert!(!secret.is_empty());

    let dbg = format!("{secret:?}");
    assert_eq!(dbg, "SecretBytes([REDACTED])");
    assert!(!dbg.contains("222"));
    assert!(!dbg.contains("DE"));

    let json = serde_json::to_string(&secret).expect("serialize SecretBytes");
    let decoded: SecretBytes = serde_json::from_str(&json).expect("deserialize SecretBytes");
    assert_eq!(decoded, secret);

    secret.zeroize();
    assert!(secret.is_empty());
}

#[test]
fn dns_zone_origin_and_gslb_coords_helpers_work() {
    let zone = sample_dns_zone();
    assert_eq!(zone.canonical_origin(), "example.com");
    assert_eq!(canonicalize_origin("."), ".");
    assert_eq!(canonicalize_origin("  .  "), ".");
    assert_eq!(canonicalize_origin("Sub.Example.ORG..."), "sub.example.org");

    let pool = sample_gslb_pool();
    let ep = &pool.endpoints[0];
    assert!((ep.lat_degrees() - 39.9042).abs() < 1e-6);
    assert!((ep.lon_degrees() - 116.4074).abs() < 1e-6);

    assert_eq!(GslbEndpoint::from_degrees(f64::NAN, f64::INFINITY), (0, 0));
}

#[test]
fn dns_ctrl_models_json_roundtrip() {
    let zone = sample_dns_zone();
    let key_mat = DnssecKeyMaterial {
        key_id: DnssecKeyMaterial::format_key_id(&zone.id, true, 54321),
        zone_id: zone.id.clone(),
        tenant_id: zone.tenant_id.clone(),
        key_tag: 54321,
        algorithm: 13,
        is_ksk: true,
        active: true,
        dnskey_rdata: vec![0x01, 0x01, 0x03, 0x0d, 0x11, 0x22],
        ds_sha256_digest: [0x99; 32],
        encrypted_private_key: SealedBlob {
            key_id: 2,
            nonce: [0x0A; 12],
            ciphertext: vec![1, 2, 3, 4],
            algorithm: Some("ml-kem-1024+hkdf-sha384+aes-256-gcm".to_owned()),
            kem_ciphertext: Some(vec![0x11; 1568]),
            hkdf_salt: Some(vec![0x22; 16]),
        },
    };
    assert_eq!(key_mat.key_id, "zone-1:ksk:54321");

    let snapshot = sample_dns_snapshot();
    let json = serde_json::to_string(&(key_mat.clone(), snapshot.clone()))
        .expect("serialize DNS JSON tuple");
    let decoded: (DnssecKeyMaterial, DnsClusterSnapshot) =
        serde_json::from_str(&json).expect("deserialize DNS JSON tuple");
    assert_eq!(decoded.0, key_mat);
    assert_eq!(decoded.1, snapshot);
}

fn sample_ctrl_to_dns_frames(snapshot: &DnsClusterSnapshot) -> Vec<CtrlToDnsFrame> {
    let zone = snapshot.zones[0].clone();
    let record = snapshot.records[0].clone();
    let pool = snapshot.gslb_pools[0].clone();
    let key = snapshot.dnssec_keys[0].clone();
    let geo = snapshot.geo_overrides[0].clone();
    let health = snapshot
        .health
        .clone()
        .unwrap_or_else(|| GslbHealthSnapshot {
            timestamp_ms: 0,
            endpoints: Vec::new(),
        });

    vec![
        CtrlToDnsFrame::FullSnapshot(snapshot.clone()),
        CtrlToDnsFrame::DeltaBatch {
            from_rev: Revision::new(42),
            to_rev: Revision::new(53),
            events: vec![
                DnsRevisionEvent {
                    revision: Revision::new(43),
                    timestamp_ms: 1_750_000_001_000,
                    op: DnsConfigDeltaOp::UpsertZone(Box::new(zone.clone())),
                },
                DnsRevisionEvent {
                    revision: Revision::new(44),
                    timestamp_ms: 1_750_000_001_100,
                    op: DnsConfigDeltaOp::DeleteZone(zone.id.clone()),
                },
                DnsRevisionEvent {
                    revision: Revision::new(45),
                    timestamp_ms: 1_750_000_001_200,
                    op: DnsConfigDeltaOp::UpsertRecord(Box::new(record.clone())),
                },
                DnsRevisionEvent {
                    revision: Revision::new(46),
                    timestamp_ms: 1_750_000_001_300,
                    op: DnsConfigDeltaOp::DeleteRecord(record.id),
                },
                DnsRevisionEvent {
                    revision: Revision::new(47),
                    timestamp_ms: 1_750_000_001_400,
                    op: DnsConfigDeltaOp::UpsertGslbPool(Box::new(pool.clone())),
                },
                DnsRevisionEvent {
                    revision: Revision::new(48),
                    timestamp_ms: 1_750_000_001_500,
                    op: DnsConfigDeltaOp::DeleteGslbPool(pool.id),
                },
                DnsRevisionEvent {
                    revision: Revision::new(49),
                    timestamp_ms: 1_750_000_001_600,
                    op: DnsConfigDeltaOp::UpsertDnssecKey(Box::new(key.clone())),
                },
                DnsRevisionEvent {
                    revision: Revision::new(50),
                    timestamp_ms: 1_750_000_001_700,
                    op: DnsConfigDeltaOp::DeleteDnssecKey(key.key_id),
                },
                DnsRevisionEvent {
                    revision: Revision::new(51),
                    timestamp_ms: 1_750_000_001_800,
                    op: DnsConfigDeltaOp::DeleteDnssecKeysForZone(zone.id),
                },
                DnsRevisionEvent {
                    revision: Revision::new(52),
                    timestamp_ms: 1_750_000_001_900,
                    op: DnsConfigDeltaOp::UpsertGeoOverride(geo.clone()),
                },
                DnsRevisionEvent {
                    revision: Revision::new(53),
                    timestamp_ms: 1_750_000_002_000,
                    op: DnsConfigDeltaOp::DeleteGeoOverride(geo.id),
                },
            ],
        },
        CtrlToDnsFrame::HealthSnapshot(health),
        CtrlToDnsFrame::Dns01ChallengeCommand {
            challenge_id: "dns01-1".to_owned(),
            op: Dns01ChallengeOp::Upsert(Dns01ChallengeLease {
                challenge_id: "dns01-1".to_owned(),
                fqdn: "_acme-challenge.example.com".to_owned(),
                txt_value: "digest-value-b64url".to_owned(),
                ttl_secs: 60,
            }),
        },
        CtrlToDnsFrame::Dns01ChallengeCommand {
            challenge_id: "dns01-1".to_owned(),
            op: Dns01ChallengeOp::Remove {
                challenge_id: "dns01-1".to_owned(),
            },
        },
        CtrlToDnsFrame::RenewNodeCert,
        CtrlToDnsFrame::Pong(777),
    ]
}

fn sample_dns_to_ctrl_frames() -> Vec<DnsToCtrlFrame> {
    vec![
        DnsToCtrlFrame::Hello {
            node_id: NodeId::new("dns-bj-01"),
            last_seen_rev: Revision::new(41),
            capabilities: vec![
                "udp".to_owned(),
                "tcp".to_owned(),
                "dot".to_owned(),
                "doh".to_owned(),
                "dnssec".to_owned(),
                "gslb".to_owned(),
            ],
        },
        DnsToCtrlFrame::Dns01ChallengeAck {
            challenge_id: "dns01-1".to_owned(),
            ok: true,
            error: None,
        },
        DnsToCtrlFrame::Heartbeat {
            node_id: NodeId::new("dns-bj-01"),
            applied_rev: Revision::new(53),
            uptime_secs: 3600,
            queries_total: 1_234_567,
        },
        DnsToCtrlFrame::Ping(777),
    ]
}

#[test]
fn ctrl_and_dns_frames_roundtrip_with_postcard_and_json() {
    let snapshot = sample_dns_snapshot();
    for frame in &sample_ctrl_to_dns_frames(&snapshot) {
        let wire = encode_frame(frame).expect("encode CtrlToDnsFrame");
        let decoded: CtrlToDnsFrame = decode_frame(&wire).expect("decode CtrlToDnsFrame");
        assert_eq!(&decoded, frame);

        let json = serde_json::to_string(frame).expect("json encode CtrlToDnsFrame");
        let json_decoded: CtrlToDnsFrame =
            serde_json::from_str(&json).expect("json decode CtrlToDnsFrame");
        assert_eq!(&json_decoded, frame);
    }

    let dns_frames = sample_dns_to_ctrl_frames();
    let mut stream_buf = BytesMut::new();
    for frame in &dns_frames {
        encode_frame_into(frame, &mut stream_buf, 1024 * 1024).expect("encode DnsToCtrlFrame");
        let json = serde_json::to_string(frame).expect("json encode DnsToCtrlFrame");
        let json_decoded: DnsToCtrlFrame =
            serde_json::from_str(&json).expect("json decode DnsToCtrlFrame");
        assert_eq!(&json_decoded, frame);
    }

    let full = stream_buf.split().freeze();
    let mut rx_buf = BytesMut::new();
    let mut decoded_dns = Vec::new();
    for chunk in full.chunks(11) {
        rx_buf.extend_from_slice(chunk);
        while let Some(frame) =
            try_decode_frame::<DnsToCtrlFrame>(&mut rx_buf, 1024 * 1024).expect("stream decode")
        {
            decoded_dns.push(frame);
        }
    }
    assert!(rx_buf.is_empty());
    assert_eq!(decoded_dns, dns_frames);
}
