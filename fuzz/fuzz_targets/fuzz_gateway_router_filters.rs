#![no_main]

use arbitrary::Arbitrary;
use http::{HeaderMap, HeaderName, HeaderValue, Method, Request, Uri};
use libfuzzer_sys::fuzz_target;
use nozdormu_edge_proxy::{GatewayRouter, apply_request_filters};
use nozdormu_gateway_ir::{
    ClientMtlsSpec, CorsPolicy, GatewayFeatureDefaults, GatewayId, HeaderMatch, L7RouteSpec,
    ListenerId, ListenerProtocol, ListenerSpec, PathMatch, PathRewrite, QueryParamMatch, RouteId,
    RouteMatch, TlsMode,
};
use nozdormu_proto::{SiteId, UpstreamPoolId};

#[derive(Arbitrary, Debug)]
struct FuzzRouterInput {
    host: String,
    sni: Option<String>,
    path: String,
    method: String,
    headers: Vec<(String, String)>,
    listener_port: u16,
    route_prefix: String,
    route_regex: String,
    route_host: String,
    redirect_scheme: Option<String>,
    redirect_host: Option<String>,
    redirect_port: Option<u16>,
    redirect_status: u16,
    rewrite_host: Option<String>,
    rewrite_path: Option<String>,
    cors_origins: Vec<String>,
    cors_creds: bool,
    matched_prefix_len: usize,
    is_tls: bool,
}

fuzz_target!(|input: FuzzRouterInput| {
    let listeners = vec![
        ListenerSpec {
            id: ListenerId::new("ns/gw/catchall"),
            bind_addr: "0.0.0.0".to_owned(),
            port: 443,
            protocol: ListenerProtocol::Https,
            hostnames: Vec::new(),
            tls_mode: TlsMode::Terminate,
            pqc_strict: false,
            client_mtls: ClientMtlsSpec::default(),
            proxy_protocol: false,
            trusted_proxy_cidrs: Vec::new(),
            cert_ids: Vec::new(),
            alpn_protocols: Vec::new(),
            feature_defaults: GatewayFeatureDefaults::default(),
        },
        ListenerSpec {
            id: ListenerId::new("ns/gw/exact"),
            bind_addr: "0.0.0.0".to_owned(),
            port: 443,
            protocol: ListenerProtocol::Https,
            hostnames: vec!["api.example.com".to_owned()],
            tls_mode: TlsMode::Terminate,
            pqc_strict: false,
            client_mtls: ClientMtlsSpec::default(),
            proxy_protocol: false,
            trusted_proxy_cidrs: Vec::new(),
            cert_ids: Vec::new(),
            alpn_protocols: Vec::new(),
            feature_defaults: GatewayFeatureDefaults::default(),
        },
        ListenerSpec {
            id: ListenerId::new("ns/gw/wc"),
            bind_addr: "0.0.0.0".to_owned(),
            port: 443,
            protocol: ListenerProtocol::Https,
            hostnames: vec!["*.wildcard.org".to_owned()],
            tls_mode: TlsMode::Terminate,
            pqc_strict: false,
            client_mtls: ClientMtlsSpec::default(),
            proxy_protocol: false,
            trusted_proxy_cidrs: Vec::new(),
            cert_ids: Vec::new(),
            alpn_protocols: Vec::new(),
            feature_defaults: GatewayFeatureDefaults::default(),
        },
    ];

    let routes = vec![
        L7RouteSpec {
            id: RouteId::new("r1"),
            site_id: SiteId::new("r1"),
            gateway_id: Some(GatewayId::new("ns/gw/exact")),
            listener_port: Some(443),
            namespace: "ns".to_owned(),
            name: "r1".to_owned(),
            creation_timestamp_unix: 1,
            is_grpc: false,
            matches: vec![RouteMatch {
                hostnames: vec![input.route_host.clone()],
                path: Some(PathMatch::PathPrefix(input.route_prefix)),
                ..Default::default()
            }],
            filters: Vec::new(),
            backends: Vec::new(),
            static_dir: None,
            module: None,
            timeouts: None,
            retry: None,
            policy: Default::default(),
            flags: Default::default(),
        },
        L7RouteSpec {
            id: RouteId::new("r2"),
            site_id: SiteId::new("r2"),
            gateway_id: Some(GatewayId::new("ns/gw/catchall")),
            listener_port: Some(443),
            namespace: "ns".to_owned(),
            name: "r2".to_owned(),
            creation_timestamp_unix: 2,
            is_grpc: false,
            matches: vec![RouteMatch {
                hostnames: vec!["*.wildcard.org".to_owned(), "*".to_owned()],
                path: Some(PathMatch::RegularExpression(input.route_regex)),
                method: Some("GET".to_owned()),
                headers: vec![HeaderMatch {
                    name: "x-env".to_owned(),
                    value: "canary".to_owned(),
                    is_regex: false,
                }],
                query_params: vec![QueryParamMatch {
                    name: "v".to_owned(),
                    value: "2".to_owned(),
                    is_regex: false,
                }],
                ..Default::default()
            }],
            filters: Vec::new(),
            backends: Vec::new(),
            static_dir: None,
            module: None,
            timeouts: None,
            retry: None,
            policy: Default::default(),
            flags: Default::default(),
        },
    ];

    if let Ok(router) = GatewayRouter::from_routes_and_listeners(&routes, &listeners) {
        let port = Some(input.listener_port);
        let _ = router.resolve_fast(port, &input.host, &input.path);
        let _ = router.resolve_fast(Some(443), &input.host, &input.path);
        let _ = router.is_misdirected_https(Some(443), input.sni.as_deref(), &input.host);

        let method = Method::from_bytes(input.method.as_bytes()).unwrap_or(Method::GET);
        let uri: Uri = input.path.parse().unwrap_or_else(|_| Uri::from_static("/"));
        let mut hmap = HeaderMap::new();
        for (k, v) in input.headers.into_iter().take(8) {
            if let (Ok(hn), Ok(hv)) = (
                HeaderName::from_bytes(k.as_bytes()),
                HeaderValue::from_str(&v),
            ) {
                hmap.append(hn, hv);
            }
        }
        let _ = router.resolve_full(Some(443), &input.host, &method, &uri, &hmap);
    }

    // Exercise request filters against arbitrary inputs.
    let filters = vec![
        nozdormu_gateway_ir::RouteFilter::Cors(CorsPolicy {
            allow_origins: input.cors_origins.into_iter().take(4).collect(),
            allow_methods: vec!["*".to_owned()],
            allow_headers: vec!["*".to_owned()],
            expose_headers: vec!["x-exp".to_owned()],
            allow_credentials: input.cors_creds,
            max_age_secs: Some(60),
        }),
        nozdormu_gateway_ir::RouteFilter::UrlRewrite {
            hostname: input.rewrite_host,
            path: input
                .rewrite_path
                .map(PathRewrite::ReplacePrefixMatch),
        },
        nozdormu_gateway_ir::RouteFilter::RequestRedirect {
            scheme: input.redirect_scheme,
            hostname: input.redirect_host,
            path: None,
            port: input.redirect_port,
            status_code: input.redirect_status,
        },
        nozdormu_gateway_ir::RouteFilter::RequestMirror {
            backend_pool: UpstreamPoolId::new("shadow"),
            fraction_per_mille: 500,
        },
    ];
    let uri: Uri = input.path.parse().unwrap_or_else(|_| Uri::from_static("/"));
    let mut req = Request::builder()
        .method(Method::from_bytes(input.method.as_bytes()).unwrap_or(Method::GET))
        .uri(uri)
        .body(nozdormu_edge_upstream::empty_body())
        .unwrap_or_else(|_| Request::new(nozdormu_edge_upstream::empty_body()));
    if let Ok(hv) = HeaderValue::from_str(&input.host) {
        req.headers_mut().insert(http::header::HOST, hv.clone());
        req.headers_mut().insert(http::header::ORIGIN, hv);
    }
    let _ = apply_request_filters(&mut req, &filters, input.matched_prefix_len, input.is_tls);
});
