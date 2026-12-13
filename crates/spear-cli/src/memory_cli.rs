//! Memory store CLI (`spear memory {stats|purge|smoke|backup}`).

use anyhow::{Result, bail};
use clap::{Args, Subcommand};
use spear_core::config::load_config;
use spear_memory::admin::{cmd_purge, run_memory_smoke};
use spear_memory::backup::run_memory_backup;
use spear_memory::vector_store::MemoryStore;

#[derive(Args)]
pub struct MemoryArgs {
    #[command(subcommand)]
    pub command: MemoryCmd,
}

#[derive(Subcommand)]
pub enum MemoryCmd {
    /// Show memory store statistics for a user scope
    Stats {
        #[arg(long, default_value = "default")]
        user_id: String,
    },
    /// Purge memories for a user scope (requires --yes)
    Purge {
        #[arg(long)]
        user_id: String,
        #[arg(long, default_value = "")]
        source: String,
        #[arg(long)]
        yes: bool,
    },
    /// Run memory extraction smoke verification
    Smoke,
    /// Snapshot the semantic memory directory under DATA_DIR/memory-backups
    Backup,
}

pub async fn run_memory_cli(args: MemoryArgs) -> Result<()> {
    let cfg = load_config()?;
    match args.command {
        MemoryCmd::Smoke => {
            let val = run_memory_smoke(&cfg, None, None).await?;
            println!("{}", serde_json::to_string_pretty(&val)?);
            Ok(())
        }
        MemoryCmd::Backup => {
            match run_memory_backup(&cfg.data_dir)? {
                Some(path) => println!("Memory backup written to {}", path.display()),
                None => println!("No fresh memory backup needed."),
            }
            Ok(())
        }
        MemoryCmd::Stats { user_id } => {
            let store = MemoryStore::open(&cfg.data_dir, None)?;
            let stats = store.stats(&user_id)?;
            println!("{}", serde_json::to_string_pretty(&stats)?);
            Ok(())
        }
        MemoryCmd::Purge {
            user_id,
            source,
            yes,
        } => {
            if !yes {
                bail!("Pass --yes to purge memories.");
            }
            let deleted = cmd_purge(&cfg, &user_id, &source, yes)?;
            println!("Deleted {deleted} memory record(s).");
            Ok(())
        }
    }
}
