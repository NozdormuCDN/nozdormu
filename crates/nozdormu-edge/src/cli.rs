//! Reusable CLI entrypoint for `nozdormu-edge` and downstream distributions (`nozdormu-pro`).

use std::io::{self, Write as _};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::ExitCode;

use clap::Parser;

use crate::config::{EdgeConfig, EdgeMode, EdgeRole};
use crate::error::EdgeError;
use crate::extensions::EdgeExtensions;
use crate::runtime::EdgeRuntime;

#[derive(Debug, Parser)]
#[command(
    name = "nozdormu-edge",
    version,
    about = "NozdormuCDN high-performance edge data-plane proxy"
)]
struct Cli {
    /// Path to the TOML configuration file.
    #[arg(long, value_name = "PATH", required_unless_present = "gateway_file")]
    config: Option<PathBuf>,

    /// Operating mode override (`standalone`, `cluster`, `file-watch`, or `kubernetes`).
    #[arg(long, value_parser = ["standalone", "cluster", "file-watch", "kubernetes"])]
    mode: Option<String>,

    /// Path to YAML kubeconfig file for `--mode kubernetes` (defaults to In-Cluster SA).
    #[arg(long, value_name = "PATH")]
    kubeconfig: Option<PathBuf>,

    /// Explicit In-Cluster Kubernetes API service host (overrides default `kubernetes.default.svc`).
    #[arg(long, value_name = "HOST")]
    kube_host: Option<String>,

    /// Explicit In-Cluster Kubernetes API service port (overrides default `443`).
    #[arg(long, value_name = "PORT")]
    kube_port: Option<String>,

    /// Pod name used as leader-election Lease holder identity in `--mode kubernetes`.
    #[arg(long, value_name = "NAME")]
    pod_name: Option<String>,

    /// Local Pod IP injected into Peer-Ring `self_endpoints` in `--mode kubernetes`.
    #[arg(long, value_name = "IP")]
    pod_ip: Option<String>,

    /// Path to TOML/YAML gateway configuration file or directory for `--mode file-watch`.
    #[arg(long, value_name = "PATH")]
    gateway_file: Option<PathBuf>,

    /// Process role override (`native`, `front`, or `worker`).
    #[arg(long, value_parser = ["native", "front", "worker"])]
    role: Option<String>,

    /// Override `[admin].listen_addr` (e.g. `127.0.0.1:9101` for `front` admin).
    #[arg(long, value_name = "ADDR")]
    admin_bind: Option<SocketAddr>,

    /// IPC directory shared between `front` and `worker` processes.
    #[arg(long, value_name = "PATH")]
    front_ipc_dir: Option<PathBuf>,

    /// Worker incarnation identifier when `--role worker`.
    #[arg(long, value_name = "N")]
    worker_incarnation: Option<u64>,

    /// Optional single-use join token override for cold cluster enrollment.
    #[arg(long, value_name = "TOKEN")]
    join_token: Option<String>,

    /// Validate the configuration file and exit without starting listeners.
    #[arg(long)]
    check: bool,
}

/// Parses command-line arguments and runs `nozdormu-edge` with the supplied [`EdgeExtensions`].
#[must_use]
pub fn run_cli_with_extensions(extensions: EdgeExtensions) -> ExitCode {
    if let Err(err) = nozdormu_hearth_guard::enforce_startup() {
        let _ = writeln!(io::stderr(), "nozdormu-edge error: {err}");
        return ExitCode::FAILURE;
    }
    let cli = Cli::parse();
    match run_cli(&cli, extensions) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            let _ = writeln!(io::stderr(), "nozdormu-edge error: {err}");
            ExitCode::FAILURE
        }
    }
}

#[allow(clippy::too_many_lines)]
fn run_cli(cli: &Cli, extensions: EdgeExtensions) -> Result<(), EdgeError> {
    let mut cfg = match &cli.config {
        Some(path) => EdgeConfig::from_toml_file(path)?,
        None => EdgeConfig::from_toml_str("mode = 'file-watch'")?,
    };
    if let Some(mode_str) = cli.mode.as_deref() {
        cfg.mode = match mode_str {
            "standalone" => EdgeMode::Standalone,
            "cluster" => EdgeMode::Cluster,
            "file-watch" => EdgeMode::FileWatch,
            "kubernetes" => EdgeMode::Kubernetes,
            other => {
                return Err(EdgeError::Config(format!("unsupported mode `{other}`")));
            }
        };
    }
    if let Some(ref kc_path) = cli.kubeconfig {
        let kc = cfg.kubernetes.get_or_insert_with(Default::default);
        kc.kubeconfig_path = Some(kc_path.clone());
    }
    if let Some(ref host) = cli.kube_host {
        let kc = cfg.kubernetes.get_or_insert_with(Default::default);
        kc.in_cluster_host = Some(host.clone());
    }
    if let Some(ref port) = cli.kube_port {
        let kc = cfg.kubernetes.get_or_insert_with(Default::default);
        kc.in_cluster_port = Some(port.clone());
    }
    if let Some(ref pod_name) = cli.pod_name {
        if let Some(cluster) = &mut cfg.cluster
            && cfg.mode == EdgeMode::Kubernetes
        {
            cluster.node_id.clone_from(pod_name);
        } else {
            let kc = cfg.kubernetes.get_or_insert_with(Default::default);
            kc.pod_name = Some(pod_name.clone());
        }
    }
    if let Some(ref pod_ip) = cli.pod_ip {
        let kc = cfg.kubernetes.get_or_insert_with(Default::default);
        kc.pod_ip = Some(pod_ip.clone());
    }
    if let Some(ref gw_path) = cli.gateway_file {
        cfg.gateway_file = Some(gw_path.clone());
    }
    if let Some(role_str) = cli.role.as_deref() {
        cfg.role = match role_str {
            "native" => EdgeRole::Native,
            "front" => EdgeRole::Front,
            "worker" => EdgeRole::Worker,
            other => {
                return Err(EdgeError::Config(format!("unsupported role `{other}`")));
            }
        };
    }
    if let Some(addr) = cli.admin_bind {
        cfg.admin.listen_addr = Some(addr);
    }
    if let Some(ref dir) = cli.front_ipc_dir {
        cfg.front_ipc_dir = Some(dir.clone());
    }
    if let Some(inc) = cli.worker_incarnation {
        cfg.worker_incarnation = Some(inc);
    }
    if let Some(ref token) = cli.join_token {
        let cluster = cfg.cluster.as_mut().ok_or_else(|| {
            EdgeError::Config("`--join-token` requires a `[cluster]` section in config".to_owned())
        })?;
        cluster.join_token = Some(token.clone());
    }

    if cli.check {
        if let Some(spec) = cfg.validate_check_with_extensions(&extensions)?
            && let Some(plan) = spec.local
        {
            let mut report = serde_json::to_value(plan.as_ref())
                .map_err(|err| EdgeError::Config(err.to_string()))?;
            report["enabled"] = serde_json::json!(spec.enabled);
            report["state"] = serde_json::json!(spec.storage_dir);
            let _ = writeln!(io::stdout(), "{report:#}");
        } else if let Some(path) = cli.config.as_ref().or(cli.gateway_file.as_ref()) {
            let _ = writeln!(io::stdout(), "configuration OK: {}", path.display());
        }
        return Ok(());
    }

    init_tracing(&cfg.log_level);

    let workers = cfg.workers.unwrap_or_else(|| {
        std::thread::available_parallelism().map_or(2, std::num::NonZeroUsize::get)
    });
    let dedicated_io = cfg.role == EdgeRole::Native
        && cfg.reuse_port
        && cfg.effective_listeners_per_addr() > 1
        && (matches!(
            cfg.mode,
            crate::config::EdgeMode::FileWatch | crate::config::EdgeMode::Kubernetes
        ) || !cfg.listeners.http.is_empty()
            || !cfg.listeners.https.is_empty());
    let (ctrl_threads, thread_name) = if dedicated_io {
        (workers.clamp(1, 2), "nozdormu-edge-ctrl")
    } else {
        (workers.max(1), "nozdormu-edge-worker")
    };

    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(ctrl_threads)
        .max_blocking_threads(workers.clamp(4, 16))
        .thread_name(thread_name)
        .enable_all()
        .build()?;

    runtime.block_on(async move {
        let handle = EdgeRuntime::start_async_with_extensions(&cfg, extensions).await?;
        tracing::info!(
            mode = ?cfg.mode,
            role = ?cfg.role,
            http = ?handle.http_addrs(),
            https = ?handle.https_addrs(),
            h3 = ?handle.h3_addrs(),
            admin = ?handle.admin_addr(),
            workers,
            "nozdormu-edge started"
        );
        tokio::select! {
            () = wait_for_shutdown_signal() => {
                tracing::info!("shutdown signal received, draining active connections");
            }
            () = handle.wait_retired() => {
                tracing::info!("worker retired cleanly by Front lease arbitrator");
            }
        }
        handle.shutdown().await;
        Ok(())
    })
}

fn init_tracing(level: &str) {
    let max_level = level
        .trim()
        .parse::<tracing::Level>()
        .unwrap_or(tracing::Level::INFO);
    let _ = tracing_subscriber::fmt()
        .with_max_level(max_level)
        .with_target(false)
        .try_init();
}

async fn wait_for_shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        let mut sigterm = signal(SignalKind::terminate()).ok();
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            () = async {
                if let Some(ref mut s) = sigterm {
                    let _ = s.recv().await;
                } else {
                    std::future::pending::<()>().await;
                }
            } => {}
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}
