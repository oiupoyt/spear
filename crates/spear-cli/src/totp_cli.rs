//! TOTP 2FA provisioning CLI (`spear totp {setup|status|reset}`).

use anyhow::{Result, bail};
use clap::{Args, Subcommand};
use spear_core::totp::{
    generate_base32_secret, is_totp_configured, provisioning_uri, remove_setup_files,
    render_qr_ascii, write_setup_files,
};

#[derive(Args)]
pub struct TotpArgs {
    #[command(subcommand)]
    pub command: TotpCmd,
}

#[derive(Subcommand)]
pub enum TotpCmd {
    /// Generate and store a new TOTP secret in /etc/spear/totp.secret
    Setup,
    /// Show whether TOTP 2FA is configured
    Status,
    /// Remove TOTP secret and attempt lockout files
    Reset,
}

pub fn run_totp_cli(args: TotpArgs) -> Result<()> {
    match args.command {
        TotpCmd::Setup => {
            if matches!(is_totp_configured(), Ok(true)) {
                bail!("TOTP is already configured. Run `spear totp reset` first.");
            }
            let secret = generate_base32_secret();
            let uri = provisioning_uri(&secret, "Spear Operator", "Spear");
            write_setup_files(&secret)?;
            if let Ok(qr) = render_qr_ascii(&uri) {
                println!("{qr}");
            }
            println!("Secret: {secret}");
            println!("URI: {uri}");
            println!("Stored in /etc/spear/totp.secret");
            Ok(())
        }
        TotpCmd::Status => {
            match is_totp_configured() {
                Ok(true) => println!("TOTP status: configured (/etc/spear/totp.secret)"),
                Ok(false) => println!("TOTP status: not configured"),
                Err(e) => println!("TOTP status: error ({e})"),
            }
            Ok(())
        }
        TotpCmd::Reset => {
            remove_setup_files()?;
            println!("Removed /etc/spear/totp.secret and /etc/spear/totp.attempts");
            Ok(())
        }
    }
}
