//! CLI entrypoint for the stateless `nozdormu-k8s-ctrl` Kubernetes Gateway API control plane.

use std::fs;
use std::io::{self, Write as _};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::ExitCode;

use clap::Parser;
use mimalloc::MiMalloc;
use nozdormu_gateway_k8s::KubeProviderConfig;
use nozdormu_k8s_client::{KubeClient, KubeClientConfig};
use nozdormu_k8s_ctrl::{K8sCtrlConfig, K8sCtrlError, K8sCtrlServer};

#[global_allocator]
static GLOBAL: MiMalloc = MiMalloc;

#[derive(Debug, Parser)]
#[command(
    name = "nozdormu-k8s-ctrl",
    version,
    about = "Stateless Kubernetes Gateway API control plane pushing V3 IR over mTLS H2 WatchHub"
)]
struct Cli {
    /// mTLS HTTP/2 `WatchHub` listen address.
    #[arg(long, default_value = "0.0.0.0:9444")]
    listen: SocketAddr,
    /// Cluster CA PEM path used to verify connecting edge nodes.
    #[arg(long)]
    ca_cert: PathBuf,
    /// Server TLS certificate chain PEM path.
    #[arg(long)]
    server_cert: PathBuf,
    /// Server TLS private key PEM path.
    #[arg(long)]
    server_key: PathBuf,
    /// Optional kubeconfig path (defaults to In-Cluster `ServiceAccount`).
    #[arg(long)]
    kubeconfig: Option<PathBuf>,
    /// Optional In-Cluster `APIServer` host override.
    #[arg(long)]
    kube_host: Option<String>,
    /// Optional In-Cluster `APIServer` port override.
    #[arg(long)]
    kube_port: Option<String>,
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let _ = tracing_subscriber::fmt().with_target(false).try_init();
    let rt = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(r) => r,
        Err(err) => {
            let _ = writeln!(io::stderr(), "nozdormu-k8s-ctrl runtime error: {err}");
            return ExitCode::FAILURE;
        }
    };
    match rt.block_on(run(cli)) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            let _ = writeln!(io::stderr(), "nozdormu-k8s-ctrl error: {err}");
            ExitCode::FAILURE
        }
    }
}

async fn run(cli: Cli) -> Result<(), K8sCtrlError> {
    let kube_cfg = match cli.kubeconfig {
        Some(path) => KubeClientConfig::from_kubeconfig_path(&path)?,
        None => {
            KubeClientConfig::from_in_cluster(cli.kube_host.as_deref(), cli.kube_port.as_deref())
        }
    };
    let kube_client = KubeClient::new(kube_cfg)?;
    let cfg = K8sCtrlConfig {
        listen_addr: cli.listen,
        cluster_ca_pem: fs::read_to_string(cli.ca_cert)?,
        server_cert_pem: fs::read_to_string(cli.server_cert)?,
        server_key_pem: fs::read_to_string(cli.server_key)?,
        provider: KubeProviderConfig::default(),
    };
    let handle = K8sCtrlServer::start(cfg, kube_client).await?;
    let _ = tokio::signal::ctrl_c().await;
    handle.shutdown().await;
    Ok(())
}
