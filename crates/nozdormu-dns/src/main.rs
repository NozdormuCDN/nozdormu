#![forbid(unsafe_code)]
//! `nozdormu-dns` authoritative `DNS` and `GSLB` daemon binary entrypoint.

use std::io::{self, Write as _};
use std::path::PathBuf;
use std::process::ExitCode;

use clap::Parser;
use mimalloc::MiMalloc;
use nozdormu_dns::{DnsConfig, DnsError, DnsMode, DnsRuntime};

#[global_allocator]
static GLOBAL: MiMalloc = MiMalloc;

#[derive(Debug, Parser)]
#[command(
    name = "nozdormu-dns",
    version,
    about = "NozdormuCDN authoritative DNS and GSLB intelligent routing daemon"
)]
struct Cli {
    /// Path to the TOML configuration file.
    #[arg(long, value_name = "PATH")]
    config: PathBuf,

    /// Operating mode override (`standalone`, `cluster`, or `kubernetes`).
    #[arg(long, value_parser = ["standalone", "cluster", "kubernetes"])]
    mode: Option<String>,

    /// Path to YAML kubeconfig file for `--mode kubernetes`.
    #[arg(long, value_name = "PATH")]
    kubeconfig: Option<PathBuf>,

    /// Explicit In-Cluster Kubernetes API host override.
    #[arg(long, value_name = "HOST")]
    kube_host: Option<String>,

    /// Explicit In-Cluster Kubernetes API port override.
    #[arg(long, value_name = "PORT")]
    kube_port: Option<String>,

    /// Validate the configuration file and exit without binding listeners.
    #[arg(long = "check-config")]
    check_config: bool,
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match run_cli(&cli) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            let _ = writeln!(io::stderr(), "nozdormu-dns error: {err}");
            ExitCode::FAILURE
        }
    }
}

fn run_cli(cli: &Cli) -> Result<(), DnsError> {
    let mut cfg = DnsConfig::from_toml_file(&cli.config)?;
    if let Some(mode_str) = cli.mode.as_deref() {
        cfg.mode = match mode_str {
            "standalone" => DnsMode::Standalone,
            "cluster" => DnsMode::Cluster,
            "kubernetes" => DnsMode::Kubernetes,
            other => {
                return Err(DnsError::Config(format!("unsupported mode `{other}`")));
            }
        };
    }
    if let Some(ref p) = cli.kubeconfig {
        cfg.kubernetes
            .get_or_insert_with(Default::default)
            .kubeconfig_path = Some(p.clone());
    }
    if let Some(ref h) = cli.kube_host {
        cfg.kubernetes
            .get_or_insert_with(Default::default)
            .in_cluster_host = Some(h.clone());
    }
    if let Some(ref p) = cli.kube_port {
        cfg.kubernetes
            .get_or_insert_with(Default::default)
            .in_cluster_port = Some(p.clone());
    }

    if cli.check_config {
        cfg.validate_check()?;
        let _ = writeln!(io::stdout(), "configuration OK: {}", cli.config.display());
        return Ok(());
    }

    init_tracing(&cfg.log_level);

    let workers = cfg.workers.unwrap_or_else(|| {
        std::thread::available_parallelism().map_or(2, std::num::NonZeroUsize::get)
    });

    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(workers.max(1))
        .thread_name("nozdormu-dns-worker")
        .enable_all()
        .build()?;

    runtime.block_on(async move {
        let handle = DnsRuntime::start(&cfg).await?;
        tracing::info!(
            mode = ?cfg.mode,
            udp = ?handle.udp_addrs(),
            tcp = ?handle.tcp_addrs(),
            dot = ?handle.dot_addrs(),
            doh = ?handle.doh_addrs(),
            admin = ?handle.admin_addr(),
            workers,
            "nozdormu-dns started"
        );
        wait_for_shutdown_signal().await;
        tracing::info!("shutdown signal received, draining active DNS connections");
        let report = handle.shutdown().await;
        tracing::info!(
            clean = report.clean,
            remaining = report.remaining_connections,
            "nozdormu-dns stopped"
        );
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
