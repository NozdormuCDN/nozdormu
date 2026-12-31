#![forbid(unsafe_code)]
//! `nozdormu-dns` authoritative `DNS` and `GSLB` daemon binary entrypoint.

use std::fs;
use std::io::{self, Write as _};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Duration;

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
    if let Err(err) = nozdormu_hearth_guard::enforce_startup() {
        let _ = writeln!(io::stderr(), "nozdormu-dns error: {err}");
        return ExitCode::FAILURE;
    }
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

    nozdormu_dns::init_dynamic_logger(&cfg.log_level, &cfg.log_format);

    let workers = cfg.workers.unwrap_or_else(|| {
        std::thread::available_parallelism().map_or(2, std::num::NonZeroUsize::get)
    });

    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(workers.max(1))
        .thread_name("nozdormu-dns-worker")
        .enable_all()
        .build()?;

    let config_path = cli.config.clone();
    let reload_secs = cfg.observability.reload_interval_secs;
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
            log_format = %cfg.log_format,
            "nozdormu-dns started"
        );
        wait_for_shutdown_with_reload(&handle, &config_path, reload_secs).await;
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

fn fnv1a_bytes(bytes: &[u8]) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in bytes {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x0100_0000_01b3);
    }
    h
}

fn try_reload_file(handle: &nozdormu_dns::DnsDaemonHandle, path: &Path, last_hash: &mut u64) {
    let Ok(raw) = fs::read_to_string(path) else {
        handle.server_handle().diagnostics().record_reload_err();
        tracing::warn!(path = %path.display(), "config reload failed: could not read file");
        return;
    };
    let hash = fnv1a_bytes(raw.as_bytes());
    if hash == *last_hash {
        return;
    }
    let parsed = match DnsConfig::from_toml_str(&raw) {
        Ok(c) => c,
        Err(err) => {
            handle.server_handle().diagnostics().record_reload_err();
            tracing::warn!(error = %err, path = %path.display(), "config hot-reload rejected (TOML parse error); keeping previous config");
            return;
        }
    };
    match handle.reload_from_config(&parsed) {
        Ok(()) => {
            *last_hash = hash;
            tracing::info!(path = %path.display(), "config hot-reloaded successfully");
        }
        Err(err) => {
            tracing::warn!(error = %err, path = %path.display(), "config hot-reload rejected; keeping previous config");
        }
    }
}

async fn wait_for_shutdown_with_reload(
    handle: &nozdormu_dns::DnsDaemonHandle,
    config_path: &Path,
    reload_secs: u64,
) {
    let mut last_hash = fs::read(config_path).map_or(0, |b| fnv1a_bytes(&b));
    let mut interval = tokio::time::interval(Duration::from_secs(reload_secs.max(1)));
    interval.tick().await;

    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        let mut sigterm = signal(SignalKind::terminate()).ok();
        let mut sighup = signal(SignalKind::hangup()).ok();
        loop {
            tokio::select! {
                _ = tokio::signal::ctrl_c() => break,
                () = async {
                    if let Some(ref mut s) = sigterm {
                        let _ = s.recv().await;
                    } else {
                        std::future::pending::<()>().await;
                    }
                } => break,
                () = async {
                    if let Some(ref mut s) = sighup {
                        let _ = s.recv().await;
                    } else {
                        std::future::pending::<()>().await;
                    }
                } => {
                    last_hash = 0; // force reload on explicit SIGHUP
                    try_reload_file(handle, config_path, &mut last_hash);
                }
                _ = interval.tick(), if reload_secs > 0 => {
                    if let Ok(bytes) = fs::read(config_path)
                        && fnv1a_bytes(&bytes) != last_hash
                    {
                        try_reload_file(handle, config_path, &mut last_hash);
                    }
                }
            }
        }
    }
    #[cfg(not(unix))]
    {
        loop {
            tokio::select! {
                _ = tokio::signal::ctrl_c() => break,
                _ = interval.tick(), if reload_secs > 0 => {
                    if let Ok(bytes) = fs::read(config_path)
                        && fnv1a_bytes(&bytes) != last_hash
                    {
                        try_reload_file(handle, config_path, &mut last_hash);
                    }
                }
            }
        }
    }
}
