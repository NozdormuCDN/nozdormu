#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::print_stdout,
    clippy::print_stderr,
    clippy::too_many_lines
)]
//! Live TCP OWASP CRS v4.25.2 `go-ftw` harness server for `nozdormu-edge`.
//!
//! Spawns a pure-Rust async HTTP/1.1 Albedo reflection backend and fronts it with a real
//! `EdgeRuntime::start_with_waf_sink` proxy instance writing raw ModSecurity-compatible audit
//! lines synchronously so `ghcr.io/coreruleset/go-ftw` can assert every triggered rule ID.

use std::fs::{self, File, OpenOptions};
use std::io::{BufWriter, Write as _};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64_STD;
use bytes::Bytes;
use clap::Parser;
use http::header::CONTENT_TYPE;
use http::{HeaderName, HeaderValue, Method, Request, Response, StatusCode};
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
use nozdormu_edge_waf::WafAuditSink;
use nozdormu_gateway_ir::GlobalFeatureGates;
use nozdormu_proto::{CompressionConfig, SiteId, SiteWafBinding, WafMode, WafProfileId};
use parking_lot::Mutex;
use serde_json::Value as JsonValue;
use tokio::net::TcpListener;

const FTW_TESTING_CONF: &str = r#"
SecAuditEngine On
SecResponseBodyMimeType text/plain

SecAction "id:900005,\
  phase:1,\
  nolog,\
  pass,\
  ctl:ruleEngine=DetectionOnly,\
  ctl:ruleRemoveById=910000,\
  setvar:tx.blocking_paranoia_level=4,\
  setvar:tx.crs_validate_utf8_encoding=1,\
  setvar:tx.crs_xml_attr_inspect=1,\
  setvar:tx.arg_name_length=100,\
  setvar:tx.arg_length=400,\
  setvar:tx.total_arg_length=64000,\
  setvar:tx.max_num_args=255,\
  setvar:tx.max_file_size=64100,\
  setvar:tx.combined_file_sizes=65535"

SecRule REQUEST_HEADERS:X-CRS-Test "@rx ^.*$" \
  "id:999999,\
  phase:1,\
  pass,\
  t:none,\
  log,\
  msg:'X-CRS-Test %{MATCHED_VAR}',\
  ctl:ruleRemoveById=1-999999"
"#;

#[derive(Debug, Parser)]
#[command(name = "ftw_crs_harness")]
struct Args {
    /// Edge proxy HTTP listen address.
    #[arg(long, default_value = "127.0.0.1:18080")]
    edge_addr: SocketAddr,
    /// Built-in Albedo reflection backend listen address.
    #[arg(long, default_value = "127.0.0.1:18081")]
    albedo_addr: SocketAddr,
    /// Output log file consumed by `go-ftw`.
    #[arg(long, default_value = "/tmp/nozdormu-ftw/error.log")]
    error_log: PathBuf,
    /// Path to `coraza.conf-recommended`.
    #[arg(
        long,
        default_value = "/home/ric/dev/coraza/coraza/coraza.conf-recommended"
    )]
    coraza_conf: PathBuf,
    /// Path to `coreruleset-4.25.2` root directory.
    #[arg(
        long,
        default_value = "/home/ric/dev/coraza/benchmarks/dredge-vs-vectorscan-crs4252/coreruleset-4.25.2"
    )]
    crs_dir: PathBuf,
}

#[derive(Debug)]
struct SyncErrorLogSink {
    writer: Mutex<BufWriter<File>>,
}

impl SyncErrorLogSink {
    fn open(path: &Path) -> Result<Self, std::io::Error> {
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)?;
        }
        let file = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(path)?;
        Ok(Self {
            writer: Mutex::new(BufWriter::new(file)),
        })
    }
}

impl WafAuditSink for SyncErrorLogSink {
    fn push_ocsf(&self, _site_id: &SiteId, ocsf_json: Vec<u8>) {
        let Ok(val) = serde_json::from_slice::<JsonValue>(&ocsf_json) else {
            return;
        };
        let Some(messages) = val
            .get("finding_info")
            .and_then(|f| f.get("messages"))
            .and_then(JsonValue::as_array)
        else {
            return;
        };
        let mut guard = self.writer.lock();
        for msg in messages {
            let raw = msg
                .get("data")
                .and_then(|d| d.get("raw"))
                .and_then(JsonValue::as_str)
                .or_else(|| msg.get("message").and_then(JsonValue::as_str));
            if let Some(line) = raw {
                let _ = writeln!(guard, "{line}");
            }
        }
        let _ = guard.flush();
    }
}

fn load_crs_waf_files(
    coraza_conf: &Path,
    crs_dir: &Path,
) -> Result<Vec<StandaloneWafFile>, Box<dyn std::error::Error>> {
    let mut files = vec![
        StandaloneWafFile {
            path: "000-coraza-recommended.conf".to_owned(),
            content: Some(fs::read_to_string(coraza_conf)?),
            file_path: None,
        },
        StandaloneWafFile {
            path: "001-ftw-testing.conf".to_owned(),
            content: Some(FTW_TESTING_CONF.to_owned()),
            file_path: None,
        },
        StandaloneWafFile {
            path: "002-crs-setup.conf".to_owned(),
            content: Some(fs::read_to_string(crs_dir.join("crs-setup.conf.example"))?),
            file_path: None,
        },
    ];

    let rules_dir = crs_dir.join("rules");
    let mut conf_entries = Vec::new();
    let mut data_entries = Vec::new();
    for entry in fs::read_dir(&rules_dir)? {
        let entry = entry?;
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if path
            .extension()
            .is_some_and(|e| e.eq_ignore_ascii_case("conf"))
        {
            conf_entries.push((name.to_owned(), path));
        } else if path
            .extension()
            .is_some_and(|e| e.eq_ignore_ascii_case("data"))
        {
            data_entries.push((name.to_owned(), path));
        }
    }
    conf_entries.sort_by(|a, b| a.0.cmp(&b.0));
    data_entries.sort_by(|a, b| a.0.cmp(&b.0));

    for (name, path) in data_entries {
        let body = fs::read_to_string(&path)?;
        files.push(StandaloneWafFile {
            path: name.clone(),
            content: Some(body.clone()),
            file_path: None,
        });
        files.push(StandaloneWafFile {
            path: format!("rules/{name}"),
            content: Some(body),
            file_path: None,
        });
    }
    for (name, path) in conf_entries {
        files.push(StandaloneWafFile {
            path: format!("rules/{name}"),
            content: Some(fs::read_to_string(&path)?),
            file_path: None,
        });
    }
    Ok(files)
}

async fn handle_albedo(req: Request<Incoming>) -> Result<Response<Full<Bytes>>, hyper::Error> {
    if req.method() == Method::CONNECT {
        return Ok(Response::builder()
            .status(StatusCode::NOT_FOUND)
            .header(CONTENT_TYPE, "text/plain")
            .body(Full::new(Bytes::from_static(b"404 page not found\n")))
            .unwrap_or_else(|_| Response::new(Full::new(Bytes::new()))));
    }
    let path = req.uri().path().to_owned();
    let body = req.into_body().collect().await?.to_bytes();

    if path == "/reflect" {
        let mut status = StatusCode::OK;
        let mut resp_builder = Response::builder();
        let mut has_ct = false;
        let mut out_body = Bytes::new();
        if let Ok(JsonValue::Object(map)) = serde_json::from_slice::<JsonValue>(&body) {
            let mut recognized = false;
            if let Some(st) = map.get("status").and_then(JsonValue::as_u64)
                && let Ok(code) = u16::try_from(st)
                && let Ok(sc) = StatusCode::from_u16(code)
            {
                status = sc;
                recognized = true;
            }
            if let Some(JsonValue::Object(hdrs)) = map.get("headers") {
                recognized = true;
                for (k, v) in hdrs {
                    if let (Some(vs), Ok(hn), Ok(hv)) = (
                        v.as_str(),
                        HeaderName::from_bytes(k.as_bytes()),
                        HeaderValue::from_str(v.as_str().unwrap_or("")),
                    ) {
                        if hn == CONTENT_TYPE {
                            has_ct = true;
                        }
                        let _ = vs;
                        resp_builder = resp_builder.header(hn, hv);
                    }
                }
            }
            if let Some(enc) = map
                .get("encodedBody")
                .or_else(|| map.get("encoded_body"))
                .and_then(JsonValue::as_str)
            {
                recognized = true;
                let cleaned: String = enc.chars().filter(|c| !c.is_ascii_whitespace()).collect();
                if let Ok(decoded) = B64_STD.decode(cleaned.as_bytes()) {
                    out_body = Bytes::from(decoded);
                }
            } else if let Some(b) = map.get("body").and_then(JsonValue::as_str) {
                recognized = true;
                out_body = Bytes::copy_from_slice(b.as_bytes());
            }
            if !recognized {
                out_body = body;
            }
        }
        if !has_ct {
            resp_builder = resp_builder.header(CONTENT_TYPE, "text/plain");
        }
        return Ok(resp_builder
            .status(status)
            .body(Full::new(out_body))
            .unwrap_or_else(|_| Response::new(Full::new(Bytes::new()))));
    }

    Ok(Response::builder()
        .status(StatusCode::OK)
        .header(CONTENT_TYPE, "text/plain")
        .body(Full::new(Bytes::new()))
        .unwrap_or_else(|_| Response::new(Full::new(Bytes::new()))))
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt::init();
    let args = Args::parse();

    let albedo_listener = TcpListener::bind(args.albedo_addr).await?;
    let actual_albedo = albedo_listener.local_addr()?;
    tokio::spawn(async move {
        while let Ok((stream, _)) = albedo_listener.accept().await {
            let io = TokioIo::new(stream);
            tokio::spawn(async move {
                let _ = http1::Builder::new()
                    .serve_connection(io, service_fn(handle_albedo))
                    .await;
            });
        }
    });

    let files = load_crs_waf_files(&args.coraza_conf, &args.crs_dir)?;
    let sink = Arc::new(SyncErrorLogSink::open(&args.error_log)?);
    let cfg = EdgeConfig {
        mode: EdgeMode::Standalone,
        workers: Some(4),
        reuse_port: false,
        listeners_per_addr: 1,
        listeners: ListenersConfig {
            http: vec![args.edge_addr],
            https: Vec::new(),
        },
        features: GlobalFeatureGates::on_demand(),
        upstreams: vec![StandaloneUpstreamConfig {
            id: "albedo".to_owned(),
            endpoints: vec![UpstreamEndpointConfig {
                addr: actual_albedo.to_string(),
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
            id: "owasp-crs-4252".to_owned(),
            content_sha256: None,
            directives: None,
            files,
            inbound_only: false,
            request_body_inspect_limit: None,
        }],
        sites: vec![StandaloneSiteConfig {
            id: "ftw".to_owned(),
            hosts: vec!["*".to_owned()],
            upstream_pool: "albedo".to_owned(),
            origin_shield: None,
            h3_alt_svc: false,
            cache_policy: None,
        }],
        site_governance: vec![StandaloneSiteGovernanceConfig {
            site_id: "ftw".to_owned(),
            compression: CompressionConfig {
                gzip: false,
                brotli: false,
                ..Default::default()
            },
            waf: SiteWafBinding {
                profile_id: Some(WafProfileId::new("owasp-crs-4252")),
                mode: WafMode::DetectionOnly,
                ..Default::default()
            },
            ..Default::default()
        }],
        ..Default::default()
    };

    let handle = EdgeRuntime::start_with_waf_sink(&cfg, sink as Arc<dyn WafAuditSink>)?;
    tracing::info!(
        edge_addr = %handle.http_addrs()[0],
        albedo_addr = %actual_albedo,
        error_log = %args.error_log.display(),
        "ftw_crs_harness ready"
    );

    tokio::signal::ctrl_c().await?;
    handle.shutdown().await;
    Ok(())
}
