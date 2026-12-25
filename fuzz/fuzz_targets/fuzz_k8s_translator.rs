#![no_main]

use arbitrary::Arbitrary;
use libfuzzer_sys::fuzz_target;
use nozdormu_gateway_ir::GlobalFeatureGates;
use nozdormu_gateway_k8s::{
    BackendObjectReference, ClusterSnapshotInput, Gateway, GatewayClass, GatewayClassSpec,
    GatewaySpec, GatewayTranslator, HttpRoute, HttpRouteFilter, HttpRouteMatch, HttpRouteRule,
    HttpRouteSpec, HttpRouteTimeouts, KubeCorsFilter, KubeListener, KubePathMatch,
    KubePathModifier, KubeRequestMirror, KubeRequestRedirect, KubeUrlRewrite, ParentReference,
    TranslatorConfig, parse_k8s_duration_ms,
};
use nozdormu_k8s_client::ObjectMeta;

#[derive(Arbitrary, Debug)]
struct FuzzK8sInput {
    duration_raw: String,
    listener_host: Option<String>,
    listener_port: u16,
    listener_proto_idx: u8,
    route_hosts: Vec<String>,
    path_type_idx: u8,
    path_val: String,
    timeout_req: Option<String>,
    timeout_backend: Option<String>,
    redirect_scheme: Option<String>,
    redirect_host: Option<String>,
    redirect_port: Option<u16>,
    redirect_status: Option<u16>,
    rewrite_host: Option<String>,
    rewrite_prefix: Option<String>,
    cors_origins: Vec<String>,
    mirror_percent: Option<u32>,
    raw_json: Vec<u8>,
}

fuzz_target!(|input: FuzzK8sInput| {
    // 1. Duration parser (must never panic on any UTF-8 string).
    let _ = parse_k8s_duration_ms(&input.duration_raw);

    // 2. Arbitrary JSON deserialization into Gateway API CRD models.
    let _ = serde_json::from_slice::<GatewayClass>(&input.raw_json);
    let _ = serde_json::from_slice::<Gateway>(&input.raw_json);
    if let Ok(hr) = serde_json::from_slice::<HttpRoute>(&input.raw_json) {
        let snap = ClusterSnapshotInput {
            http_routes: vec![hr],
            ..Default::default()
        };
        let cfg = TranslatorConfig {
            controller_name: "gateway.nozdormu.io/controller".to_owned(),
            global_features: GlobalFeatureGates::on_demand(),
            pod_ip: None,
            auto_tls: None,
            shield_headless_service: None,
            gateway_addresses: vec!["192.0.2.1".to_owned()],
            auto_provision_service: true,
            service_type: "ClusterIP".to_owned(),
            service_namespace: Some("gateway-system".to_owned()),
        };
        let _ = GatewayTranslator::translate(&snap, &cfg, 1, 1);
    }

    // 3. Structured Gateway + HTTPRoute translation.
    let proto = match input.listener_proto_idx % 6 {
        0 => "HTTP",
        1 => "HTTPS",
        2 => "TLS",
        3 => "TCP",
        4 => "UDP",
        _ => "INVALID",
    };
    let path_type = match input.path_type_idx % 4 {
        0 => "Exact",
        1 => "PathPrefix",
        2 => "RegularExpression",
        _ => "Unknown",
    };

    let snap = ClusterSnapshotInput {
        gateway_classes: vec![GatewayClass {
            metadata: ObjectMeta {
                name: "nozdormu".to_owned(),
                generation: Some(1),
                ..Default::default()
            },
            spec: GatewayClassSpec {
                controller_name: "gateway.nozdormu.io/controller".to_owned(),
            },
            status: None,
        }],
        gateways: vec![Gateway {
            metadata: ObjectMeta {
                name: "gw".to_owned(),
                namespace: Some("ns".to_owned()),
                generation: Some(1),
                ..Default::default()
            },
            spec: GatewaySpec {
                gateway_class_name: "nozdormu".to_owned(),
                listeners: vec![KubeListener {
                    name: "l".to_owned(),
                    port: input.listener_port,
                    protocol: proto.to_owned(),
                    hostname: input.listener_host,
                    ..Default::default()
                }],
            },
            status: None,
        }],
        http_routes: vec![HttpRoute {
            metadata: ObjectMeta {
                name: "r".to_owned(),
                namespace: Some("ns".to_owned()),
                generation: Some(1),
                ..Default::default()
            },
            spec: HttpRouteSpec {
                parent_refs: vec![ParentReference {
                    name: "gw".to_owned(),
                    ..Default::default()
                }],
                hostnames: input.route_hosts.into_iter().take(4).collect(),
                rules: vec![HttpRouteRule {
                    matches: vec![HttpRouteMatch {
                        path: Some(KubePathMatch {
                            match_type: Some(path_type.to_owned()),
                            value: Some(input.path_val),
                        }),
                        ..Default::default()
                    }],
                    filters: vec![
                        HttpRouteFilter {
                            filter_type: "RequestRedirect".to_owned(),
                            request_redirect: Some(KubeRequestRedirect {
                                scheme: input.redirect_scheme,
                                hostname: input.redirect_host,
                                port: input.redirect_port,
                                status_code: input.redirect_status,
                                path: None,
                            }),
                            ..Default::default()
                        },
                        HttpRouteFilter {
                            filter_type: "URLRewrite".to_owned(),
                            url_rewrite: Some(KubeUrlRewrite {
                                hostname: input.rewrite_host,
                                path: input.rewrite_prefix.map(|p| KubePathModifier {
                                    modifier_type: "ReplacePrefixMatch".to_owned(),
                                    replace_full_path: None,
                                    replace_prefix_match: Some(p),
                                }),
                            }),
                            ..Default::default()
                        },
                        HttpRouteFilter {
                            filter_type: "CORS".to_owned(),
                            cors: Some(KubeCorsFilter {
                                allow_origins: input.cors_origins.into_iter().take(4).collect(),
                                allow_methods: vec!["GET".to_owned()],
                                ..Default::default()
                            }),
                            ..Default::default()
                        },
                        HttpRouteFilter {
                            filter_type: "RequestMirror".to_owned(),
                            request_mirror: Some(KubeRequestMirror {
                                backend_ref: BackendObjectReference {
                                    name: "shadow".to_owned(),
                                    port: Some(8080),
                                    ..Default::default()
                                },
                                percent: input.mirror_percent,
                                fraction: None,
                            }),
                            ..Default::default()
                        },
                    ],
                    timeouts: Some(HttpRouteTimeouts {
                        request: input.timeout_req,
                        backend_request: input.timeout_backend,
                    }),
                    backend_refs: vec![BackendObjectReference {
                        name: "svc".to_owned(),
                        port: Some(80),
                        ..Default::default()
                    }],
                    ..Default::default()
                }],
            },
            status: None,
        }],
        ..Default::default()
    };

    let cfg = TranslatorConfig {
        controller_name: "gateway.nozdormu.io/controller".to_owned(),
        global_features: GlobalFeatureGates::on_demand(),
        pod_ip: None,
        auto_tls: None,
        shield_headless_service: None,
        gateway_addresses: vec!["192.0.2.1".to_owned()],
        auto_provision_service: true,
        service_type: "ClusterIP".to_owned(),
        service_namespace: Some("gateway-system".to_owned()),
    };
    let _ = GatewayTranslator::translate(&snap, &cfg, 1, 1);
});
