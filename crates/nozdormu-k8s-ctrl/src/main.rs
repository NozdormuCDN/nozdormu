//! CLI entrypoint for the stateless `nozdormu-k8s-ctrl` Kubernetes Gateway API control plane.

use std::fs;
use std::io::{self, Write as _};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::ExitCode;

use clap::Parser;
use mimalloc::MiMalloc;
use nozdormu_gateway_ir::GlobalFeatureGates;
use nozdormu_gateway_k8s::{KubeProviderConfig, WatchAuthority, WatchConfig};
use nozdormu_k8s_ctrl::{K8sCtrlServer, PemFiles, Source};
use serde::Deserialize;
use std::sync::Arc;

#[global_allocator]
static GLOBAL: MiMalloc = MiMalloc;

#[derive(Debug, Parser)]
#[command(
    name = "nozdormu-k8s-ctrl",
    version,
    about = "Stateless Kubernetes Gateway API control plane pushing V3 IR over mTLS H2 WatchHub"
)]
struct Cli {
    #[doc = "Deployment TOML with `[kubernetes]` and `[watch_hub]`."]
    #[arg(long, conflicts_with_all = ["ca_cert", "server_cert", "server_key"])]
    config: Option<PathBuf>,
    #[doc = "Unique election identity of this controller replica."]
    #[arg(long)]
    pod_name: Option<String>,
    #[doc = "Validate a deployment configuration offline."]
    #[arg(long, requires = "config")]
    check: bool,
    /// mTLS HTTP/2 `WatchHub` listen address.
    #[arg(long, default_value = "0.0.0.0:9444")]
    listen: SocketAddr,
    /// Cluster CA PEM path used to verify connecting edge nodes.
    #[arg(long, required_unless_present = "config")]
    ca_cert: Option<PathBuf>,
    /// Server TLS certificate chain PEM path.
    #[arg(long, required_unless_present = "config")]
    server_cert: Option<PathBuf>,
    /// Server TLS private key PEM path.
    #[arg(long, required_unless_present = "config")]
    server_key: Option<PathBuf>,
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

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Deployment {
    kubernetes: KubeProviderConfig,
    #[serde(default = "GlobalFeatureGates::on_demand")]
    features: GlobalFeatureGates,
    watch_hub: WatchConfig,
}

fn main() -> ExitCode {
    if let Err(err) = nozdormu_hearth_guard::enforce_startup() {
        let _ = writeln!(io::stderr(), "nozdormu-k8s-ctrl error: {err}");
        return ExitCode::FAILURE;
    }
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

async fn run(cli: Cli) -> Result<(), Box<dyn std::error::Error>> {
    let (mut provider, managed) = if let Some(path) = cli.config {
        let deployment: Deployment = toml::from_str(&fs::read_to_string(path)?)?;
        let mut provider = deployment.kubernetes;
        provider.global_features = deployment.features;
        deployment.watch_hub.identity(&provider.lease_namespace)?;
        (provider, Some(deployment.watch_hub))
    } else {
        (KubeProviderConfig::default(), None)
    };
    provider.pod_name = cli.pod_name.or(provider.pod_name);
    provider.kubeconfig_path = cli.kubeconfig.or(provider.kubeconfig_path);
    provider.in_cluster_host = cli.kube_host.or(provider.in_cluster_host);
    provider.in_cluster_port = cli.kube_port.or(provider.in_cluster_port);
    if cli.check {
        provider.validate()?;
        return Ok(());
    }
    let client = provider.client()?;
    let source = if let Some(options) = managed {
        if provider
            .pod_name
            .as_deref()
            .is_none_or(|name| name.trim().is_empty())
        {
            return Err("a Kubernetes WatchHub replica requires --pod-name".into());
        }
        Source::Managed(Arc::new(
            WatchAuthority::open(client.clone(), provider.lease_namespace.clone(), options).await?,
        ))
    } else {
        Source::Files(PemFiles {
            ca_cert: cli.ca_cert.ok_or("missing --ca-cert")?,
            server_cert: cli.server_cert.ok_or("missing --server-cert")?,
            server_key: cli.server_key.ok_or("missing --server-key")?,
        })
    };
    let handle = K8sCtrlServer::bind(cli.listen, provider, client, source).await?;
    let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    tokio::select! {
        _ = tokio::signal::ctrl_c() => {}
        _ = term.recv() => {}
    }
    handle.shutdown().await;
    Ok(())
}
