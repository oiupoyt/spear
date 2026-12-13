//! Spear binary entrypoint (`spear`).

mod host;
mod install_cli;
mod memory_cli;
mod totp_cli;
mod workshop_cli;

use anyhow::Result;
use clap::{Parser, Subcommand};
use spear_backends::model_discovery::{curated_models, discover_models};
use spear_core::backend_registry::SUPPORTED_BACKENDS;
use spear_core::config::load_config;
use spear_memory::admin::run_memory_smoke;
use std::time::Duration;
use tracing_subscriber::EnvFilter;

#[derive(Parser)]
#[command(
    name = "spear",
    version,
    about = "Spear — Personal Agent Bridge & Multi-Backend Runtime (forked from Kai)"
)]
struct Cli {
    #[command(subcommand)]
    command: Option<Commands>,
}

#[derive(Subcommand)]
enum Commands {
    /// Run the Spear daemon (default when no subcommand is specified)
    Run,
    /// Manage protected installation (/etc/spear, /opt/spear, service units)
    Install(install_cli::InstallArgs),
    /// Manage TOTP two-factor authentication secrets
    Totp(totp_cli::TotpArgs),
    /// Manage semantic memory storage, backups, and smoke verification
    Memory(memory_cli::MemoryArgs),
    /// Administer Workshop identities, transcripts, routes, and model catalogues
    Workshop(workshop_cli::WorkshopArgs),
    /// Run end-to-end smoke checks
    Smoke {
        #[command(subcommand)]
        target: SmokeTarget,
    },
    /// Discover live models across all supported agent backends
    RefreshModels,
}

#[derive(Subcommand)]
enum SmokeTarget {
    /// Run semantic memory extraction smoke test
    Memory,
}

fn init_logging() {
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    let _ = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_target(false)
        .try_init();
}

#[tokio::main]
async fn main() -> Result<()> {
    init_logging();
    let cli = Cli::parse();

    match cli.command.unwrap_or(Commands::Run) {
        Commands::Run => host::run_daemon().await,
        Commands::Install(args) => install_cli::run_install_cli(args),
        Commands::Totp(args) => totp_cli::run_totp_cli(args),
        Commands::Memory(args) => memory_cli::run_memory_cli(args).await,
        Commands::Workshop(args) => workshop_cli::run_workshop_cli(args).await,
        Commands::Smoke {
            target: SmokeTarget::Memory,
        } => {
            let cfg = load_config()?;
            let val = run_memory_smoke(&cfg, None, None).await?;
            println!("{}", serde_json::to_string_pretty(&val)?);
            Ok(())
        }
        Commands::RefreshModels => {
            let cfg = load_config()?;
            let mut out = serde_json::Map::new();
            let timeout = Duration::from_secs(cfg.model_catalogue_refresh_timeout_s);
            for backend in SUPPORTED_BACKENDS {
                let models = discover_models(backend, &cfg.default_provider, timeout)
                    .await
                    .unwrap_or_else(|_| curated_models(backend, &cfg.default_provider));
                out.insert((*backend).to_string(), serde_json::json!(models));
            }
            println!("{}", serde_json::to_string_pretty(&out)?);
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::CommandFactory;
    use tempfile::tempdir;

    #[test]
    fn cli_parses_all_subcommands_and_renders_units() {
        Cli::command().debug_assert();
        let parsed = Cli::try_parse_from(["spear", "install", "apply", "--dry-run"]).unwrap();
        assert!(matches!(parsed.command, Some(Commands::Install(_))));
        let parsed_ws =
            Cli::try_parse_from(["spear", "workshop", "client-access", "list-humans"]).unwrap();
        assert!(matches!(parsed_ws.command, Some(Commands::Workshop(_))));

        let dir = tempdir().unwrap();
        let unit = install_cli::render_systemd_unit(dir.path());
        assert!(unit.contains("/bin/spear"));
        assert!(unit.contains("/etc/spear/.env"));
        let plist = install_cli::render_launchd_plist(dir.path());
        assert!(plist.contains("com.syrinx.spear"));
    }
}
