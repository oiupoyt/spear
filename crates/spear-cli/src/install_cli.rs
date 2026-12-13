//! Installation & protected-mode setup CLI (`spear install {config|apply|status|runtime-access}`).

use anyhow::Result;
use clap::{Args, Subcommand};
use spear_core::backend_registry::{
    DEFAULT_BACKENDS_YAML, SUPPORTED_BACKENDS, load_backend_registry,
};
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Args)]
pub struct InstallArgs {
    #[command(subcommand)]
    pub command: InstallCmd,
}

#[derive(Subcommand)]
pub enum InstallCmd {
    /// Create a starter install.conf configuration file
    Config {
        #[arg(long, default_value = "install.conf")]
        output: PathBuf,
    },
    /// Apply protected installation layout (/etc/spear, /opt/spear, systemd/launchd templates)
    Apply {
        #[arg(long)]
        dry_run: bool,
        #[arg(long, default_value = "/etc/spear")]
        etc_dir: PathBuf,
        #[arg(long, default_value = "/opt/spear")]
        opt_dir: PathBuf,
    },
    /// Show current Spear installation status
    Status,
    /// List configured runtime backend registry entries
    RuntimeAccess,
}

pub fn render_systemd_unit(opt_dir: &Path) -> String {
    format!(
        "[Unit]\n\
         Description=Spear Agent Daemon\n\
         After=network-online.target\n\
         Wants=network-online.target\n\n\
         [Service]\n\
         Type=simple\n\
         WorkingDirectory={0}\n\
         ExecStart={0}/bin/spear\n\
         EnvironmentFile=/etc/spear/.env\n\
         Restart=always\n\
         RestartSec=5\n\n\
         [Install]\n\
         WantedBy=multi-user.target\n",
        opt_dir.display()
    )
}

pub fn render_launchd_plist(opt_dir: &Path) -> String {
    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
         <!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n\
         <plist version=\"1.0\">\n\
         <dict>\n\
           <key>Label</key><string>com.syrinx.spear</string>\n\
           <key>ProgramArguments</key><array><string>{0}/bin/spear</string></array>\n\
           <key>RunAtLoad</key><true/>\n\
           <key>KeepAlive</key><true/>\n\
         </dict>\n\
         </plist>\n",
        opt_dir.display()
    )
}

pub fn run_install_cli(args: InstallArgs) -> Result<()> {
    match args.command {
        InstallCmd::Config { output } => {
            let starter = "# Spear protected installation configuration\n\
                           SPEAR_INSTALL_DIR=/opt/spear\n\
                           SPEAR_ETC_DIR=/etc/spear\n\
                           SPEAR_DEPLOYMENT_MODE=protected\n\
                           SPEAR_ENABLED_ADAPTERS=workshop\n";
            fs::write(&output, starter)?;
            println!("Wrote starter install config to {}", output.display());
            Ok(())
        }
        InstallCmd::Apply {
            dry_run,
            etc_dir,
            opt_dir,
        } => {
            let dry = dry_run || std::env::var("DRY_RUN").as_deref() == Ok("1");
            let unit = render_systemd_unit(&opt_dir);
            let plist = render_launchd_plist(&opt_dir);
            if dry {
                println!("[dry-run] Would ensure {}", etc_dir.display());
                println!("[dry-run] Would ensure {}/bin", opt_dir.display());
                println!("[dry-run] Systemd unit spear.service:\n{unit}");
                println!("[dry-run] Launchd plist com.syrinx.spear.plist:\n{plist}");
                return Ok(());
            }
            fs::create_dir_all(&etc_dir)?;
            fs::create_dir_all(opt_dir.join("bin"))?;
            fs::write(opt_dir.join("spear.service"), unit)?;
            fs::write(opt_dir.join("com.syrinx.spear.plist"), plist)?;
            println!(
                "Applied Spear directories ({}, {}) and unit templates.",
                etc_dir.display(),
                opt_dir.display()
            );
            Ok(())
        }
        InstallCmd::Status => {
            let etc = Path::new("/etc/spear");
            println!("Spear installation status:");
            println!("  /etc/spear present: {}", etc.is_dir());
            println!("  /etc/spear/.env: {}", etc.join(".env").is_file());
            println!(
                "  /etc/spear/backends.yaml: {}",
                Path::new(DEFAULT_BACKENDS_YAML).is_file()
            );
            println!(
                "  /etc/spear/totp.secret: {}",
                etc.join("totp.secret").is_file()
            );
            println!("  Supported backends: {}", SUPPORTED_BACKENDS.join(", "));
            Ok(())
        }
        InstallCmd::RuntimeAccess => {
            let reg = load_backend_registry(None)?;
            if reg.is_empty() {
                println!("No backends registered in {DEFAULT_BACKENDS_YAML}.");
            } else {
                for (name, b) in reg {
                    println!(
                        "{}: driver={} runtime={} command={}",
                        name, b.driver, b.runtime, b.command
                    );
                }
            }
            Ok(())
        }
    }
}
