#![forbid(unsafe_code)]
//! Binary entrypoint for `nozdormu-ctrl`.

use std::io::Write as _;
use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Parser, Subcommand};
use mimalloc::MiMalloc;
use nozdormu_ctrl::{
    BootstrapTokenInput, CtrlConfig, CtrlDaemon, bootstrap_admin_token, wait_for_shutdown_signal,
};
use nozdormu_proto::SecretText;
use serde::Serialize;
use tracing::{error, info};

#[global_allocator]
static GLOBAL: MiMalloc = MiMalloc;

#[derive(Debug, Parser)]
#[command(
    name = "nozdormu-ctrl",
    version,
    about = "NozdormuCDN control-plane daemon"
)]
struct Cli {
    /// Path to the TOML configuration file.
    #[arg(long, global = true, value_name = "PATH")]
    config: Option<PathBuf>,

    /// Validate configuration and exit 0 without starting servers.
    #[arg(long)]
    check: bool,

    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Debug, Subcommand)]
enum TrustCommand {
    Show,
    Prepare,
    Activate {
        #[arg(long)]
        digest: String,
    },
    Rollback {
        #[arg(long)]
        digest: String,
    },
    Retire {
        #[arg(long)]
        digest: String,
    },
}

impl TrustCommand {
    async fn execute(&self, cfg: &CtrlConfig) -> Result<(), String> {
        use nozdormu_ctrl_pki::{TrustAction, change_cluster_trust};
        let store = nozdormu_ctrl::open_store(cfg)
            .await
            .map_err(|e| e.to_string())?;
        if !cfg.kek_path.exists() && !cfg.resolved_kek_kem_path().exists() {
            return Err("missing envelope key".into());
        }
        let cipher = nozdormu_ctrl::load_or_generate_kek_with_kem(
            &cfg.kek_path,
            &cfg.resolved_kek_kem_path(),
            cfg.kek_key_id,
        )
        .map_err(|e| e.to_string())?;
        let action = match self {
            TrustCommand::Show => TrustAction::Show,
            TrustCommand::Prepare => TrustAction::Prepare,
            TrustCommand::Activate { digest } => TrustAction::Activate(digest),
            TrustCommand::Rollback { digest } => TrustAction::Rollback(digest),
            TrustCommand::Retire { digest } => TrustAction::Retire(digest),
        };
        let roots = change_cluster_trust(store.as_ref(), &cipher, &cfg.cluster_policy(), action)
            .await
            .map_err(|e| e.to_string())?;
        std::io::stdout()
            .lock()
            .write_all(roots.as_bytes())
            .map_err(|e| e.to_string())
    }
}

#[derive(Debug, Subcommand)]
enum Command {
    #[command(about = "Manage the cluster trust bundle and active signer offline")]
    Trust {
        #[command(subcommand)]
        action: TrustCommand,
    },
    /// Start the control-plane daemon (default when no subcommand is given).
    Run,
    /// Create or ensure an Admin API token in the store without starting network servers.
    BootstrapToken {
        /// Human-readable label for the Admin token.
        #[arg(long, default_value = "bootstrap-admin")]
        name: String,
        /// Pre-computed 64-character SHA-256 hex digest of the token.
        #[arg(long, conflicts_with_all = ["token_file", "token"])]
        token_hash: Option<String>,
        /// Path to a file containing the raw bearer token.
        #[arg(long, conflicts_with_all = ["token_hash", "token"])]
        token_file: Option<PathBuf>,
        /// Explicit raw bearer token secret.
        #[arg(long, conflicts_with_all = ["token_hash", "token_file"])]
        token: Option<String>,
        /// Issue a new Admin token even if an active Admin token already exists.
        #[arg(long)]
        force: bool,
        /// Output JSON instead of human-readable text.
        #[arg(long)]
        json: bool,
    },
}

#[derive(Serialize)]
struct BootstrapJsonOut<'a> {
    created: bool,
    token_id: Option<&'a str>,
    token: Option<&'a str>,
}

#[tokio::main]
async fn main() -> ExitCode {
    if let Err(err) = nozdormu_hearth_guard::enforce_startup() {
        let mut out = std::io::stderr().lock();
        let _ = writeln!(out, "error: {err}");
        return ExitCode::FAILURE;
    }
    init_tracing();
    let cli = Cli::parse();

    match run_cli(cli).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(msg) => {
            let mut err = std::io::stderr().lock();
            let _ = writeln!(err, "error: {msg}");
            ExitCode::FAILURE
        }
    }
}

fn init_tracing() {
    let subscriber = tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .finish();
    let _ = tracing::subscriber::set_global_default(subscriber);
}

async fn run_cli(cli: Cli) -> Result<(), String> {
    let config_path = cli
        .config
        .ok_or_else(|| "--config <PATH> is required".to_owned())?;
    let cfg = CtrlConfig::from_file(&config_path).map_err(|e| e.to_string())?;

    if cli.check {
        let mut out = std::io::stdout().lock();
        let _ = writeln!(out, "configuration `{}` is valid", config_path.display());
        return Ok(());
    }

    match cli.command {
        Some(Command::Trust { action }) => action.execute(&cfg).await,
        Some(Command::BootstrapToken {
            name,
            token_hash,
            token_file,
            token,
            force,
            json,
        }) => {
            let input = if let Some(hash) = token_hash {
                BootstrapTokenInput::HashHex(hash)
            } else if let Some(path) = token_file {
                BootstrapTokenInput::TokenFile(path)
            } else if let Some(raw) = token {
                BootstrapTokenInput::RawToken(SecretText::new(raw))
            } else {
                BootstrapTokenInput::Generate
            };

            let outcome = bootstrap_admin_token(&cfg, &name, input, force)
                .await
                .map_err(|e| e.to_string())?;
            let mut out = std::io::stdout().lock();
            if json {
                let payload = BootstrapJsonOut {
                    created: outcome.created,
                    token_id: outcome.token.as_ref().map(|t| t.id.as_str()),
                    token: outcome
                        .generated_raw_token
                        .as_ref()
                        .map(SecretText::expose_secret),
                };
                let serialized = serde_json::to_string(&payload).map_err(|e| e.to_string())?;
                writeln!(out, "{serialized}").map_err(|e| e.to_string())?;
            } else if outcome.created {
                if let Some(ref raw) = outcome.generated_raw_token {
                    writeln!(out, "{}", raw.expose_secret()).map_err(|e| e.to_string())?;
                } else if let Some(ref tok) = outcome.token {
                    writeln!(out, "created admin token `{}` ({})", tok.id, tok.name)
                        .map_err(|e| e.to_string())?;
                }
            } else {
                writeln!(
                    out,
                    "active admin token already exists (pass --force to create an additional token)"
                )
                .map_err(|e| e.to_string())?;
            }
            Ok(())
        }
        Some(Command::Run) | None => {
            let handle = match CtrlDaemon::start(cfg).await {
                Ok(h) => h,
                Err(err) => {
                    error!(error = %err, "failed to start nozdormu-ctrl");
                    return Err(err.to_string());
                }
            };
            info!(
                api = ?handle.api_listen_addr(),
                hub_enroll = ?handle.hub_enroll_addr(),
                hub_mtls = ?handle.hub_mtls_addr(),
                hub_http01 = ?handle.hub_http01_addr(),
                "nozdormu-ctrl started"
            );
            wait_for_shutdown_signal().await;
            info!("shutdown signal received; stopping nozdormu-ctrl");
            handle.shutdown().await;
            info!("nozdormu-ctrl stopped cleanly");
            Ok(())
        }
    }
}
