use nozdormu_k8s_client::ObjectMeta;

use super::*;
use crate::models::{
    AllowedRoutes, BackendObjectReference, GatewayClassSpec, GatewaySpec, HttpRouteRule,
    HttpRouteSpec, LabelSelectorRequirement, RouteGroupKind, RouteNamespaces, ServicePort,
    ServiceSpec,
};

#[test]
fn hostname_intersection_rules() {
    assert_eq!(intersect_hostnames(None, &[]), vec!["*"]);
    assert_eq!(
        intersect_hostnames(Some("very.specific.com"), &[]),
        vec!["very.specific.com"]
    );
    assert_eq!(
        intersect_hostnames(
            Some("*.wildcard.io"),
            &[
                "non.matching.com".to_owned(),
                "a.wildcard.io".to_owned(),
                "deep.sub.wildcard.io".to_owned(),
            ]
        ),
        vec!["a.wildcard.io", "deep.sub.wildcard.io"]
    );
    assert_eq!(
        intersect_hostnames(Some("*.com"), &["*.example.com".to_owned()]),
        vec!["*.example.com"]
    );
    assert_eq!(
        intersect_hostnames(Some("*.example.com"), &["*.com".to_owned()]),
        vec!["*.example.com"]
    );
    assert_eq!(
        intersect_hostnames(Some("foo.com"), &["bar.com".to_owned()]),
        Vec::<String>::new()
    );
}

#[test]
fn merge_conditions_preserves_foreign_and_transition_time() {
    let existing = vec![
        mk_cond(
            "Accepted",
            "True",
            1,
            "2026-01-01T00:00:00Z",
            "Accepted",
            "old",
        ),
        mk_cond(
            "conformance.gateway.networking.k8s.io/StaleCondition",
            "True",
            1,
            "2026-01-02T00:00:00Z",
            "Stale",
            "foreign",
        ),
    ];
    let merged = merge_conditions(
        &existing,
        GATEWAY_OWNED_CONDS,
        vec![
            mk_cond(
                "Accepted",
                "True",
                2,
                "2026-12-25T00:00:00Z",
                "Accepted",
                "new",
            ),
            mk_cond(
                "Programmed",
                "True",
                2,
                "2026-12-25T00:00:00Z",
                "Programmed",
                "ok",
            ),
        ],
    );
    assert_eq!(merged.len(), 3);
    assert_eq!(merged[0].last_transition_time, "2026-01-01T00:00:00Z");
    assert_eq!(merged[1].condition_type, "Programmed");
    assert_eq!(
        merged[2].condition_type,
        "conformance.gateway.networking.k8s.io/StaleCondition"
    );
}

#[test]
fn namespace_selector_labels_and_expressions() {
    let mut labels = BTreeMap::new();
    labels.insert(
        "kubernetes.io/metadata.name".to_owned(),
        "team-a".to_owned(),
    );
    labels.insert("env".to_owned(), "prod".to_owned());
    let mut ns_map = HashMap::new();
    let ns_obj = KubeNamespace {
        metadata: ObjectMeta {
            name: "team-a".to_owned(),
            labels,
            ..Default::default()
        },
    };
    ns_map.insert("team-a", &ns_obj);
    let listener = KubeListener {
        name: "http".to_owned(),
        port: 80,
        protocol: "HTTP".to_owned(),
        allowed_routes: Some(AllowedRoutes {
            namespaces: Some(RouteNamespaces {
                from: Some("Selector".to_owned()),
                selector: Some(LabelSelector {
                    match_labels: BTreeMap::from([(
                        "kubernetes.io/metadata.name".to_owned(),
                        "team-a".to_owned(),
                    )]),
                    match_expressions: vec![LabelSelectorRequirement {
                        key: "env".to_owned(),
                        operator: "In".to_owned(),
                        values: vec!["prod".to_owned(), "staging".to_owned()],
                    }],
                }),
            }),
            kinds: vec![RouteGroupKind {
                group: None,
                kind: "HTTPRoute".to_owned(),
            }],
        }),
        ..Default::default()
    };
    assert!(namespace_allowed("infra", "team-a", &listener, &ns_map));
    assert!(!namespace_allowed("infra", "team-b", &listener, &ns_map));
}

#[test]
#[allow(clippy::too_many_lines)]
fn translator_emits_exact_reasons_and_invalid_backend_500_sentinel() {
    let cfg = TranslatorConfig {
        controller_name: "gw.test/ctrl".to_owned(),
        global_features: GlobalFeatureGates::on_demand(),
        pod_ip: None,
        auto_tls: None,
        shield_headless_service: None,
        gateway_addresses: vec!["10.0.0.1".to_owned()],
        auto_provision_service: true,
        service_type: "ClusterIP".to_owned(),
        service_namespace: Some("gateway-system".to_owned()),
    };
    let input = ClusterSnapshotInput {
        gateway_classes: vec![GatewayClass {
            metadata: ObjectMeta {
                name: "cls".to_owned(),
                generation: Some(1),
                ..Default::default()
            },
            spec: GatewayClassSpec {
                controller_name: "gw.test/ctrl".to_owned(),
            },
            status: None,
        }],
        gateways: vec![Gateway {
            metadata: ObjectMeta {
                name: "gw".to_owned(),
                namespace: Some("infra".to_owned()),
                generation: Some(1),
                ..Default::default()
            },
            spec: GatewaySpec {
                gateway_class_name: "cls".to_owned(),
                listeners: vec![KubeListener {
                    name: "http".to_owned(),
                    port: 80,
                    protocol: "HTTP".to_owned(),
                    hostname: Some("*.example.com".to_owned()),
                    ..Default::default()
                }],
            },
            status: None,
        }],
        http_routes: vec![
            HttpRoute {
                metadata: ObjectMeta {
                    name: "bad-kind".to_owned(),
                    namespace: Some("infra".to_owned()),
                    generation: Some(1),
                    ..Default::default()
                },
                spec: HttpRouteSpec {
                    parent_refs: vec![ParentReference {
                        name: "gw".to_owned(),
                        section_name: Some("http".to_owned()),
                        ..Default::default()
                    }],
                    hostnames: vec!["app.example.com".to_owned()],
                    rules: vec![HttpRouteRule {
                        backend_refs: vec![BackendObjectReference {
                            kind: Some("ConfigMap".to_owned()),
                            name: "cm".to_owned(),
                            ..Default::default()
                        }],
                        ..Default::default()
                    }],
                },
                status: None,
            },
            HttpRoute {
                metadata: ObjectMeta {
                    name: "missing-svc".to_owned(),
                    namespace: Some("infra".to_owned()),
                    generation: Some(1),
                    ..Default::default()
                },
                spec: HttpRouteSpec {
                    parent_refs: vec![ParentReference {
                        name: "gw".to_owned(),
                        section_name: Some("missing".to_owned()),
                        ..Default::default()
                    }],
                    hostnames: Vec::new(),
                    rules: vec![HttpRouteRule {
                        backend_refs: vec![BackendObjectReference {
                            name: "does-not-exist".to_owned(),
                            port: Some(8080),
                            ..Default::default()
                        }],
                        ..Default::default()
                    }],
                },
                status: None,
            },
        ],
        services: vec![Service {
            metadata: ObjectMeta {
                name: managed_service_name("infra", "gw"),
                namespace: Some("gateway-system".to_owned()),
                ..Default::default()
            },
            spec: ServiceSpec {
                cluster_ip: Some("10.43.0.99".to_owned()),
                ports: vec![ServicePort {
                    port: 80,
                    ..Default::default()
                }],
                ..Default::default()
            },
            status: None,
        }],
        ..Default::default()
    };

    let out = GatewayTranslator::translate(&input, &cfg, 1, 1);
    assert_eq!(out.managed_services.len(), 1);
    assert_eq!(out.managed_services[0].namespace, "gateway-system");
    assert_eq!(out.managed_services[0].gateway_namespace, "infra");
    assert_eq!(out.snapshot.http_routes.len(), 1);
    assert_eq!(
        out.snapshot.http_routes[0].backends[0].pool_id.as_str(),
        INVALID_BACKEND_POOL_ID
    );
    assert!(
        !out.snapshot.http_routes[0]
            .flags
            .contains(RouteFeatureFlags::DIRECT_H1_ELIGIBLE)
    );

    let bad_kind = out
        .route_statuses
        .iter()
        .find(|u| u.resource_path.ends_with("/bad-kind"))
        .expect("bad-kind status");
    assert_eq!(
        bad_kind.status_json["status"]["parents"][0]["conditions"][1]["reason"],
        "InvalidKind"
    );
    assert_eq!(
        bad_kind.status_json["status"]["parents"][0]["parentRef"]["sectionName"],
        "http"
    );

    let missing = out
        .route_statuses
        .iter()
        .find(|u| u.resource_path.ends_with("/missing-svc"))
        .expect("missing-svc status");
    assert_eq!(
        missing.status_json["status"]["parents"][0]["conditions"][0]["reason"],
        "NoMatchingParent"
    );
    assert_eq!(
        missing.status_json["status"]["parents"][0]["conditions"][1]["reason"],
        "BackendNotFound"
    );

    // Only Accepted route (bad-kind) is counted in AttachedRoutes.
    assert_eq!(
        out.gateway_statuses[0].status_json["status"]["listeners"][0]["attachedRoutes"],
        1
    );
    assert_eq!(
        out.gateway_statuses[0].status_json["status"]["addresses"][0]["value"],
        "10.43.0.99"
    );
}

#[test]
#[allow(clippy::too_many_lines)]
fn gateway_accepted_condition_tracks_valid_listeners() {
    let cfg = TranslatorConfig {
        controller_name: "gw.test/ctrl".to_owned(),
        global_features: GlobalFeatureGates::on_demand(),
        pod_ip: None,
        auto_tls: None,
        shield_headless_service: None,
        gateway_addresses: vec!["10.0.0.1".to_owned()],
        auto_provision_service: false,
        service_type: "ClusterIP".to_owned(),
        service_namespace: None,
    };
    let input = ClusterSnapshotInput {
        gateway_classes: vec![GatewayClass {
            metadata: ObjectMeta {
                name: "cls".to_owned(),
                generation: Some(1),
                ..Default::default()
            },
            spec: GatewayClassSpec {
                controller_name: "gw.test/ctrl".to_owned(),
            },
            status: None,
        }],
        gateways: vec![
            Gateway {
                metadata: ObjectMeta {
                    name: "mixed".to_owned(),
                    namespace: Some("infra".to_owned()),
                    generation: Some(1),
                    ..Default::default()
                },
                spec: GatewaySpec {
                    gateway_class_name: "cls".to_owned(),
                    listeners: vec![
                        KubeListener {
                            name: "bad".to_owned(),
                            port: 80,
                            protocol: "FOO".to_owned(),
                            ..Default::default()
                        },
                        KubeListener {
                            name: "ok".to_owned(),
                            port: 8080,
                            protocol: "HTTP".to_owned(),
                            ..Default::default()
                        },
                    ],
                },
                status: None,
            },
            Gateway {
                metadata: ObjectMeta {
                    name: "all-bad".to_owned(),
                    namespace: Some("infra".to_owned()),
                    generation: Some(1),
                    ..Default::default()
                },
                spec: GatewaySpec {
                    gateway_class_name: "cls".to_owned(),
                    listeners: vec![KubeListener {
                        name: "bad".to_owned(),
                        port: 80,
                        protocol: "BAR".to_owned(),
                        ..Default::default()
                    }],
                },
                status: None,
            },
        ],
        ..Default::default()
    };

    let out = GatewayTranslator::translate(&input, &cfg, 1, 1);
    let mixed = out
        .gateway_statuses
        .iter()
        .find(|u| u.resource_path.ends_with("/mixed"))
        .expect("mixed status");
    assert_eq!(
        mixed.status_json["status"]["conditions"][0]["status"],
        "True"
    );
    assert_eq!(
        mixed.status_json["status"]["conditions"][0]["reason"],
        "ListenersNotValid"
    );

    let all_bad = out
        .gateway_statuses
        .iter()
        .find(|u| u.resource_path.ends_with("/all-bad"))
        .expect("all-bad status");
    assert_eq!(
        all_bad.status_json["status"]["conditions"][0]["status"],
        "False"
    );
    assert_eq!(
        all_bad.status_json["status"]["conditions"][0]["reason"],
        "ListenersNotValid"
    );
    assert_eq!(
        all_bad.status_json["status"]["listeners"][0]["conditions"][0]["status"],
        "False"
    );
    assert_eq!(
        all_bad.status_json["status"]["listeners"][0]["conditions"][0]["reason"],
        "UnsupportedProtocol"
    );
}

#[test]
fn tls_listener_terminate_mode_rejected_with_unsupported_value() {
    let cfg = TranslatorConfig {
        controller_name: "gw.test/ctrl".to_owned(),
        global_features: GlobalFeatureGates::on_demand(),
        pod_ip: None,
        auto_tls: None,
        shield_headless_service: None,
        gateway_addresses: vec!["10.0.0.1".to_owned()],
        auto_provision_service: false,
        service_type: "ClusterIP".to_owned(),
        service_namespace: None,
    };
    let input = ClusterSnapshotInput {
        gateway_classes: vec![GatewayClass {
            metadata: ObjectMeta {
                name: "cls".to_owned(),
                generation: Some(1),
                ..Default::default()
            },
            spec: GatewayClassSpec {
                controller_name: "gw.test/ctrl".to_owned(),
            },
            status: None,
        }],
        gateways: vec![Gateway {
            metadata: ObjectMeta {
                name: "tls-term".to_owned(),
                namespace: Some("infra".to_owned()),
                generation: Some(1),
                ..Default::default()
            },
            spec: GatewaySpec {
                gateway_class_name: "cls".to_owned(),
                listeners: vec![KubeListener {
                    name: "tls".to_owned(),
                    port: 443,
                    protocol: "TLS".to_owned(),
                    tls: Some(crate::models::GatewayTlsConfig {
                        mode: Some("Terminate".to_owned()),
                        certificate_refs: Vec::new(),
                    }),
                    ..Default::default()
                }],
            },
            status: None,
        }],
        ..Default::default()
    };

    let out = GatewayTranslator::translate(&input, &cfg, 1, 1);
    assert_eq!(out.snapshot.listeners.len(), 0);
    let st = &out.gateway_statuses[0].status_json["status"];
    assert_eq!(st["conditions"][0]["status"], "False");
    assert_eq!(st["conditions"][0]["reason"], "ListenersNotValid");
    assert_eq!(st["listeners"][0]["conditions"][0]["status"], "False");
    assert_eq!(
        st["listeners"][0]["conditions"][0]["reason"],
        "UnsupportedValue"
    );
    assert_eq!(st["listeners"][0]["supportedKinds"], json!([]));
}

#[test]
fn duration_parser_and_ranked_hostname_intersection() {
    assert_eq!(parse_k8s_duration_ms("0s"), None);
    assert_eq!(parse_k8s_duration_ms("0ms"), None);
    assert_eq!(parse_k8s_duration_ms("500ms"), Some(500));
    assert_eq!(parse_k8s_duration_ms("1m30s"), Some(90_000));
    assert_eq!(parse_k8s_duration_ms("1h2m3s4ms"), Some(3_723_004));
    assert_eq!(parse_k8s_duration_ms("bad"), None);

    let exact =
        intersect_hostnames_ranked(Some("abc.example.com"), &["abc.example.com".to_owned()]);
    let wc = intersect_hostnames_ranked(Some("abc.example.com"), &["*.example.com".to_owned()]);
    assert_eq!(exact[0].0, "abc.example.com");
    assert_eq!(wc[0].0, "abc.example.com");
    assert!(exact[0].1 > wc[0].1);
}

#[test]
fn nozdormu_mesh_policy_emits_accepted_status_and_output() {
    use crate::models::{MeshPeerCrdSpec, MeshPolicySpec, NozdormuMeshPolicy, PolicyTargetRef};

    let cfg = TranslatorConfig {
        controller_name: "gw.test/ctrl".to_owned(),
        global_features: GlobalFeatureGates::on_demand(),
        pod_ip: None,
        auto_tls: None,
        shield_headless_service: None,
        gateway_addresses: Vec::new(),
        auto_provision_service: false,
        service_type: "ClusterIP".to_owned(),
        service_namespace: None,
    };
    let input = ClusterSnapshotInput {
        gateway_classes: vec![GatewayClass {
            metadata: ObjectMeta {
                name: "cls".to_owned(),
                generation: Some(1),
                ..Default::default()
            },
            spec: GatewayClassSpec {
                controller_name: "gw.test/ctrl".to_owned(),
            },
            status: None,
        }],
        gateways: vec![Gateway {
            metadata: ObjectMeta {
                name: "gw".to_owned(),
                namespace: Some("infra".to_owned()),
                generation: Some(1),
                ..Default::default()
            },
            spec: GatewaySpec {
                gateway_class_name: "cls".to_owned(),
                listeners: vec![KubeListener {
                    name: "http".to_owned(),
                    port: 80,
                    protocol: "HTTP".to_owned(),
                    hostname: Some("cdn.example.com".to_owned()),
                    tls: None,
                    allowed_routes: None,
                }],
            },
            status: None,
        }],
        mesh_policies: vec![NozdormuMeshPolicy {
            metadata: ObjectMeta {
                name: "mesh-global".to_owned(),
                namespace: Some("infra".to_owned()),
                generation: Some(2),
                ..Default::default()
            },
            spec: MeshPolicySpec {
                target_ref: PolicyTargetRef {
                    group: Some("gateway.networking.k8s.io".to_owned()),
                    kind: "Gateway".to_owned(),
                    name: "gw".to_owned(),
                    section_name: None,
                },
                enabled: Some(true),
                mode: Some("enforce".to_owned()),
                max_relay_hops: Some(2),
                peers: vec![MeshPeerCrdSpec {
                    node_id: "pop-sjc".to_owned(),
                    probe_addr: "198.51.100.2:9450".to_owned(),
                    relay_addr: "198.51.100.2:9451".to_owned(),
                    region: Some("us-west".to_owned()),
                    can_relay: Some(true),
                }],
            },
        }],
        ..Default::default()
    };
    let out = GatewayTranslator::translate(&input, &cfg, 1, 1);
    let mesh = out.mesh_policy.expect("mesh policy output");
    assert_eq!(mesh.mode.as_deref(), Some("enforce"));
    assert_eq!(mesh.peers.len(), 1);
    let st = out
        .policy_statuses
        .iter()
        .find(|p| p.resource_path.contains("nozdormumeshpolicies/mesh-global"))
        .expect("mesh policy status patch");
    assert_eq!(
        st.status_json["status"]["ancestors"][0]["conditions"][0]["status"],
        "True"
    );
}
