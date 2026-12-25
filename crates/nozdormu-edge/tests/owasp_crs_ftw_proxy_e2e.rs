#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::too_many_lines)]
//! Live end-to-end OWASP CRS + `Accept-Encoding` Phase 1 WAF bypass regression tests over real
//! TCP sockets using `EdgeRuntime::start_with_waf_sink`.

use std::fs;
use std::path::Path;
use std::sync::Arc;

use bytes::Bytes;
use http::header::{ACCEPT_ENCODING, CONTENT_TYPE, HOST, USER_AGENT};
use http::{Method, Request, Response, StatusCode};
use http_body_util::{BodyExt as _, Full};
use hyper::body::Incoming;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use nozdormu_edge::{
    EdgeConfig, EdgeMode, EdgeRuntime, ListenersConfig, StandaloneHealthCheckConfig,
    StandaloneLbPolicy, StandaloneSiteConfig, StandaloneSiteGovernanceConfig,
    StandaloneUpstreamConfig, StandaloneWafFile, StandaloneWafProfileConfig,
    UpstreamEndpointConfig,
};
use nozdormu_edge_waf::{MemoryWafAuditSink, WafAuditSink};
use nozdormu_gateway_ir::GlobalFeatureGates;
use nozdormu_proto::{CompressionConfig, SiteWafBinding, WafMode, WafProfileId};
use serde_json::Value as JsonValue;
use tokio::net::{TcpListener, TcpStream};

async fn spawn_albedo() -> std::net::SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let io = TokioIo::new(stream);
            tokio::spawn(async move {
                let _ = http1::Builder::new()
                    .serve_connection(
                        io,
                        service_fn(|req: Request<Incoming>| async move {
                            let path = req.uri().path().to_owned();
                            let body = req.into_body().collect().await?.to_bytes();
                            if path == "/reflect"
                                && let Ok(v) = serde_json::from_slice::<JsonValue>(&body)
                                && let Some(s) = v.get("body").and_then(JsonValue::as_str)
                            {
                                return Ok::<_, hyper::Error>(
                                    Response::builder()
                                        .status(StatusCode::OK)
                                        .header(CONTENT_TYPE, "text/plain")
                                        .body(Full::new(Bytes::copy_from_slice(s.as_bytes())))
                                        .expect("resp"),
                                );
                            }
                            Ok::<_, hyper::Error>(
                                Response::builder()
                                    .status(StatusCode::OK)
                                    .header(CONTENT_TYPE, "text/plain")
                                    .body(Full::new(Bytes::from_static(b"ok")))
                                    .expect("resp"),
                            )
                        }),
                    )
                    .await;
            });
        }
    });
    addr
}

async fn send_h1(addr: std::net::SocketAddr, req: Request<Full<Bytes>>) -> (StatusCode, String) {
    let stream = TcpStream::connect(addr).await.expect("connect");
    let io = TokioIo::new(stream);
    let (mut sender, conn) = hyper::client::conn::http1::handshake(io)
        .await
        .expect("handshake");
    tokio::spawn(async move {
        let _ = conn.await;
    });
    let resp = sender.send_request(req).await.expect("send");
    let status = resp.status();
    let bytes = resp.into_body().collect().await.expect("body").to_bytes();
    (status, String::from_utf8_lossy(&bytes).into_owned())
}

fn rule_ids_from_sink(sink: &MemoryWafAuditSink) -> Vec<u32> {
    let mut ids = Vec::new();
    for (_, raw) in sink.snapshot() {
        if let Ok(v) = serde_json::from_slice::<JsonValue>(&raw)
            && let Some(arr) = v
                .get("finding_info")
                .and_then(|f| f.get("triggered_rule_ids"))
                .and_then(JsonValue::as_array)
        {
            for item in arr {
                if let Some(id) = item.as_u64()
                    && let Ok(id32) = u32::try_from(id)
                {
                    ids.push(id32);
                }
            }
        }
    }
    ids
}

#[tokio::test]
async fn accept_encoding_payload_is_not_stripped_before_waf_phase1() {
    let albedo = spawn_albedo().await;
    let rules = r#"
SecRuleEngine On
SecRequestBodyAccess On
SecRule REQUEST_HEADERS:Accept-Encoding "@rx \(\)\s*\{\s*:\s*;\s*\}" "id:991001,phase:1,deny,log,status:403,msg:'Shellshock in Accept-Encoding'"
"#;
    let cfg = EdgeConfig {
        mode: EdgeMode::Standalone,
        reuse_port: false,
        listeners_per_addr: 1,
        listeners: ListenersConfig {
            http: vec!["127.0.0.1:0".parse().expect("addr")],
            https: Vec::new(),
        },
        features: GlobalFeatureGates::on_demand(),
        upstreams: vec![StandaloneUpstreamConfig {
            id: "origin".to_owned(),
            endpoints: vec![UpstreamEndpointConfig {
                addr: albedo.to_string(),
                weight: 1,
                tls: false,
            }],
            lb_policy: StandaloneLbPolicy::P2cEwma,
            health_check: StandaloneHealthCheckConfig::default(),
            origin_sni: None,
            origin_mtls: None,
            pqc_strict: false,
        }],
        waf_profiles: vec![StandaloneWafProfileConfig {
            id: "ae-guard".to_owned(),
            directives: Some(rules.to_owned()),
            ..Default::default()
        }],
        sites: vec![StandaloneSiteConfig {
            id: "s1".to_owned(),
            hosts: vec!["*".to_owned()],
            upstream_pool: "origin".to_owned(),
            ..Default::default()
        }],
        site_governance: vec![StandaloneSiteGovernanceConfig {
            site_id: "s1".to_owned(),
            compression: CompressionConfig {
                gzip: true,
                brotli: true,
                ..Default::default()
            },
            waf: SiteWafBinding {
                profile_id: Some(WafProfileId::new("ae-guard")),
                mode: WafMode::On,
                ..Default::default()
            },
            ..Default::default()
        }],
        ..Default::default()
    };

    let sink = Arc::new(MemoryWafAuditSink::new(64));
    let handle = EdgeRuntime::start_with_waf_sink(&cfg, Arc::clone(&sink) as Arc<dyn WafAuditSink>)
        .expect("start");
    let addr = handle.http_addrs()[0];

    let (ok_st, _) = send_h1(
        addr,
        Request::builder()
            .uri("/clean")
            .header(HOST, "example.com")
            .header(ACCEPT_ENCODING, "gzip, br")
            .body(Full::new(Bytes::new()))
            .expect("req"),
    )
    .await;
    assert_eq!(ok_st, StatusCode::OK);

    // Must be blocked with 403 even with gzip+brotli compression enabled!
    let (bad_st, _) = send_h1(
        addr,
        Request::builder()
            .uri("/probe")
            .header(HOST, "example.com")
            .header(ACCEPT_ENCODING, "gzip, () { :; }; /bin/sh -c id")
            .body(Full::new(Bytes::new()))
            .expect("req"),
    )
    .await;
    assert_eq!(bad_st, StatusCode::FORBIDDEN);
    assert!(rule_ids_from_sink(&sink).contains(&991_001));

    handle.shutdown().await;
}

#[tokio::test]
async fn get_request_with_body_is_inspected_by_waf_phase2() {
    let albedo = spawn_albedo().await;
    let rules = r#"
SecRuleEngine On
SecRequestBodyAccess On
SecRule REQUEST_HEADERS:Content-Type "^application/json" "id:992000,phase:1,t:lowercase,pass,nolog,ctl:requestBodyProcessor=JSON"
SecRule REQUEST_BODY|ARGS_POST "@rx ;\+cat" "id:992001,phase:2,deny,log,status:403,msg:'RCE in GET body'"
"#;
    let cfg = EdgeConfig {
        mode: EdgeMode::Standalone,
        reuse_port: false,
        listeners_per_addr: 1,
        listeners: ListenersConfig {
            http: vec!["127.0.0.1:0".parse().expect("addr")],
            https: Vec::new(),
        },
        features: GlobalFeatureGates::on_demand(),
        upstreams: vec![StandaloneUpstreamConfig {
            id: "origin".to_owned(),
            endpoints: vec![UpstreamEndpointConfig {
                addr: albedo.to_string(),
                weight: 1,
                tls: false,
            }],
            lb_policy: StandaloneLbPolicy::P2cEwma,
            health_check: StandaloneHealthCheckConfig::default(),
            origin_sni: None,
            origin_mtls: None,
            pqc_strict: false,
        }],
        waf_profiles: vec![StandaloneWafProfileConfig {
            id: "get-body-guard".to_owned(),
            directives: Some(rules.to_owned()),
            ..Default::default()
        }],
        sites: vec![StandaloneSiteConfig {
            id: "s1".to_owned(),
            hosts: vec!["*".to_owned()],
            upstream_pool: "origin".to_owned(),
            ..Default::default()
        }],
        site_governance: vec![StandaloneSiteGovernanceConfig {
            site_id: "s1".to_owned(),
            waf: SiteWafBinding {
                profile_id: Some(WafProfileId::new("get-body-guard")),
                mode: WafMode::On,
                ..Default::default()
            },
            ..Default::default()
        }],
        ..Default::default()
    };

    let sink = Arc::new(MemoryWafAuditSink::new(64));
    let handle = EdgeRuntime::start_with_waf_sink(&cfg, Arc::clone(&sink) as Arc<dyn WafAuditSink>)
        .expect("start");
    let addr = handle.http_addrs()[0];

    let (ok_st, _) = send_h1(
        addr,
        Request::builder()
            .method(Method::GET)
            .uri("/clean")
            .header(HOST, "example.com")
            .body(Full::new(Bytes::new()))
            .expect("req"),
    )
    .await;
    assert_eq!(ok_st, StatusCode::OK);

    let payload = Bytes::from_static(br#"{"foo":";+cat+/etc/passwd"}"#);
    let (bad_st, _) = send_h1(
        addr,
        Request::builder()
            .method(Method::GET)
            .uri("/get")
            .header(HOST, "example.com")
            .header(CONTENT_TYPE, "application/json")
            .header("content-length", payload.len().to_string())
            .body(Full::new(payload))
            .expect("req"),
    )
    .await;
    assert_eq!(bad_st, StatusCode::FORBIDDEN);
    assert!(rule_ids_from_sink(&sink).contains(&992_001));

    handle.shutdown().await;
}

#[tokio::test]
async fn owasp_crs_multiphase_live_tcp_proxy_smoke() {
    let albedo = spawn_albedo().await;
    let coraza_conf = Path::new("/home/ric/dev/coraza/coraza/coraza.conf-recommended");
    let crs_dir = Path::new(
        "/home/ric/dev/coraza/benchmarks/dredge-vs-vectorscan-crs4252/coreruleset-4.25.2",
    );
    let files = if coraza_conf.exists() && crs_dir.exists() {
        let mut f = vec![
            StandaloneWafFile {
                path: "000-coraza-recommended.conf".to_owned(),
                content: Some(fs::read_to_string(coraza_conf).expect("rec")),
                file_path: None,
            },
            StandaloneWafFile {
                path: "001-setup.conf".to_owned(),
                content: Some(
                    "SecRuleEngine DetectionOnly\nSecResponseBodyMimeType text/plain\n".to_owned(),
                ),
                file_path: None,
            },
            StandaloneWafFile {
                path: "002-crs-setup.conf".to_owned(),
                content: Some(
                    fs::read_to_string(crs_dir.join("crs-setup.conf.example")).expect("setup"),
                ),
                file_path: None,
            },
        ];
        let mut confs = Vec::new();
        let mut datas = Vec::new();
        for ent in fs::read_dir(crs_dir.join("rules")).expect("rules") {
            let p = ent.expect("ent").path();
            let name = p.file_name().expect("name").to_string_lossy().into_owned();
            if p.extension()
                .is_some_and(|ext| ext.eq_ignore_ascii_case("conf"))
            {
                confs.push((name, p));
            } else if p
                .extension()
                .is_some_and(|ext| ext.eq_ignore_ascii_case("data"))
            {
                datas.push((name, p));
            }
        }
        confs.sort_by(|a, b| a.0.cmp(&b.0));
        datas.sort_by(|a, b| a.0.cmp(&b.0));
        for (name, p) in datas {
            let body = fs::read_to_string(p).expect("data");
            f.push(StandaloneWafFile {
                path: name.clone(),
                content: Some(body.clone()),
                file_path: None,
            });
            f.push(StandaloneWafFile {
                path: format!("rules/{name}"),
                content: Some(body),
                file_path: None,
            });
        }
        for (name, p) in confs {
            f.push(StandaloneWafFile {
                path: format!("rules/{name}"),
                content: Some(fs::read_to_string(p).expect("conf")),
                file_path: None,
            });
        }
        f
    } else {
        // Fallback self-contained multiphase ruleset when external CRS corpus is absent.
        vec![StandaloneWafFile {
            path: "fallback.conf".to_owned(),
            content: Some(
                r#"
SecRuleEngine DetectionOnly
SecRequestBodyAccess On
SecResponseBodyAccess On
SecResponseBodyMimeType text/plain
SecRule REQUEST_HEADERS:User-Agent "@pm nikto" "id:913100,phase:1,log,pass,msg:'Scanner'"
SecRule ARGS "@rx union\s+select" "id:942100,phase:2,log,pass,msg:'SQLi'"
SecRule RESPONSE_BODY "@rx SQL syntax" "id:951100,phase:4,log,pass,msg:'SQL leak'"
"#
                .to_owned(),
            ),
            file_path: None,
        }]
    };

    let cfg = EdgeConfig {
        mode: EdgeMode::Standalone,
        reuse_port: false,
        listeners_per_addr: 1,
        listeners: ListenersConfig {
            http: vec!["127.0.0.1:0".parse().expect("addr")],
            https: Vec::new(),
        },
        features: GlobalFeatureGates::on_demand(),
        upstreams: vec![StandaloneUpstreamConfig {
            id: "albedo".to_owned(),
            endpoints: vec![UpstreamEndpointConfig {
                addr: albedo.to_string(),
                weight: 1,
                tls: false,
            }],
            lb_policy: StandaloneLbPolicy::P2cEwma,
            health_check: StandaloneHealthCheckConfig::default(),
            origin_sni: None,
            origin_mtls: None,
            pqc_strict: false,
        }],
        waf_profiles: vec![StandaloneWafProfileConfig {
            id: "crs".to_owned(),
            files,
            ..Default::default()
        }],
        sites: vec![StandaloneSiteConfig {
            id: "ftw".to_owned(),
            hosts: vec!["*".to_owned()],
            upstream_pool: "albedo".to_owned(),
            ..Default::default()
        }],
        site_governance: vec![StandaloneSiteGovernanceConfig {
            site_id: "ftw".to_owned(),
            compression: CompressionConfig {
                gzip: true,
                brotli: true,
                ..Default::default()
            },
            waf: SiteWafBinding {
                profile_id: Some(WafProfileId::new("crs")),
                mode: WafMode::DetectionOnly,
                ..Default::default()
            },
            ..Default::default()
        }],
        ..Default::default()
    };

    let sink = Arc::new(MemoryWafAuditSink::new(256));
    let handle = EdgeRuntime::start_with_waf_sink(&cfg, Arc::clone(&sink) as Arc<dyn WafAuditSink>)
        .expect("start");
    let addr = handle.http_addrs()[0];

    // Benign GET should produce zero alerts.
    let (st, _) = send_h1(
        addr,
        Request::builder()
            .uri("/hello?page=1")
            .header(HOST, "example.com")
            .header(ACCEPT_ENCODING, "gzip, br")
            .body(Full::new(Bytes::new()))
            .expect("req"),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(rule_ids_from_sink(&sink), Vec::<u32>::new());

    // Phase 1 Scanner UA + Phase 2 SQLi + Phase 4 SQL leak reflection.
    let _ = send_h1(
        addr,
        Request::builder()
            .method(Method::POST)
            .uri("/reflect?q=1%27%20UNION%20SELECT%20password%20FROM%20users")
            .header(HOST, "example.com")
            .header(USER_AGENT, "Nikto/2.1.6")
            .header(CONTENT_TYPE, "application/json")
            .header(ACCEPT_ENCODING, "gzip, () { :; }; /bin/sh -c id")
            .body(Full::new(Bytes::from_static(
                br#"{"body":"You have an error in your SQL syntax near foo"}"#,
            )))
            .expect("req"),
    )
    .await;
    let ids = rule_ids_from_sink(&sink);
    assert!(
        !ids.is_empty(),
        "expected CRS rules to trigger in Phase 1/2/4 and emit OCSF events"
    );
    assert!(
        ids.iter().any(|id| *id == 913_100 || *id == 942_100),
        "expected scanner/SQLi rule ID in {ids:?}"
    );

    handle.shutdown().await;
}
