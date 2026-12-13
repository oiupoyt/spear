//! Workshop operator CLI (`spear workshop ...`).

use anyhow::{Result, bail};
use clap::{Args, Subcommand};
use rusqlite::{OptionalExtension, params};
use serde_json::json;
use spear_backends::model_discovery::{curated_models, discover_models};
use spear_core::backend_registry::SUPPORTED_BACKENDS;
use spear_core::config::load_config;
use spear_core::domain::{ChannelId, OpaqueId, PrincipalId};
use spear_store::event_store::WorkshopEventStore;
use spear_workshop::bootstrap::{BootstrapHuman, ensure_workshop_bootstrapped};
use spear_workshop::client_sessions::WorkshopClientSessions;
use spear_workshop::runtime_profiles::RuntimeProfileRegistry;
use std::time::Duration;

#[derive(Args)]
pub struct WorkshopArgs {
    #[command(subcommand)]
    pub command: WorkshopCmd,
}

#[derive(Subcommand)]
pub enum WorkshopCmd {
    /// Issue or revoke human Workshop client credentials and access
    ClientAccess {
        #[command(subcommand)]
        action: ClientAccessCmd,
    },
    /// Export canonical Workshop conversation transcripts
    Transcript {
        #[command(subcommand)]
        action: TranscriptCmd,
    },
    /// Inspect or assign the generic-webhook integration route
    IntegrationRoute {
        #[command(subcommand)]
        action: IntegrationRouteCmd,
    },
    /// Inspect or refresh model discovery catalogues
    ModelCatalogue {
        #[command(subcommand)]
        action: ModelCatalogueCmd,
    },
}

#[derive(Subcommand)]
pub enum ClientAccessCmd {
    /// List canonical human principals and their direct channels
    ListHumans,
    /// Create a canonical human identity and direct channel
    ProvisionHuman {
        #[arg(long)]
        display_name: String,
        #[arg(long)]
        handle: Option<String>,
        #[arg(long, default_value = "member")]
        role: String,
    },
    /// List protected runtime profiles
    ListRuntimeProfiles,
    /// Issue a single-use browser enrollment token for a human principal
    IssueEnrollment {
        #[arg(long)]
        principal_id: String,
        #[arg(long)]
        ttl_minutes: Option<i64>,
    },
    /// Revoke a Workshop client device and all its bearer sessions
    RevokeDevice {
        #[arg(long)]
        principal_id: String,
        #[arg(long)]
        device_id: String,
    },
    /// Revoke an unredeemed enrollment grant
    RevokeEnrollment {
        #[arg(long)]
        principal_id: String,
        #[arg(long)]
        grant_id: String,
    },
}

#[derive(Subcommand)]
pub enum TranscriptCmd {
    /// Write canonical channel messages as NDJSON to stdout
    Export {
        #[arg(long)]
        channel_id: String,
    },
}

#[derive(Subcommand)]
pub enum IntegrationRouteCmd {
    /// Show configured generic integration route
    Status,
    /// Assign the generic/default route to a canonical channel
    Set {
        #[arg(long)]
        channel_id: String,
    },
}

#[derive(Subcommand)]
pub enum ModelCatalogueCmd {
    /// List curated/discovered models for all supported backends
    RefreshAll,
    /// List models for one backend + provider
    List {
        #[arg(long, default_value = "claude")]
        backend: String,
        #[arg(long, default_value = "anthropic")]
        provider: String,
    },
}

pub async fn run_workshop_cli(args: WorkshopArgs) -> Result<()> {
    let cfg = load_config()?;
    let store = WorkshopEventStore::open(&cfg.session_db_path)?;

    match args.command {
        WorkshopCmd::ClientAccess { action } => match action {
            ClientAccessCmd::ListHumans => {
                let conn = store.connection().lock().unwrap();
                let mut stmt = conn.prepare(
                    "SELECT p.id, p.display_name, hh.handle FROM principals p LEFT JOIN human_handles hh ON hh.principal_id = p.id WHERE p.kind = 'human' ORDER BY p.created_at",
                )?;
                let rows: Vec<_> = stmt
                    .query_map([], |r| {
                        Ok(json!({
                            "principal_id": r.get::<_, String>(0)?,
                            "display_name": r.get::<_, String>(1)?,
                            "handle": r.get::<_, Option<String>>(2)?,
                        }))
                    })?
                    .collect::<std::result::Result<Vec<_>, _>>()?;
                println!("{}", serde_json::to_string_pretty(&rows)?);
                Ok(())
            }
            ClientAccessCmd::ProvisionHuman {
                display_name,
                handle,
                role,
            } => {
                if !matches!(role.as_str(), "admin" | "member") {
                    bail!("--role must be 'admin' or 'member'");
                }
                let subject = handle
                    .clone()
                    .unwrap_or_else(|| display_name.to_ascii_lowercase().replace(' ', "_"));
                let boot = ensure_workshop_bootstrapped(
                    &store,
                    "Spear",
                    &[BootstrapHuman {
                        display_name,
                        role,
                        transport: "workshop".into(),
                        external_subject: subject.clone(),
                        external_channel_id: format!("dm_{subject}"),
                        runtime_profile_id: None,
                        handle,
                    }],
                    None,
                )?;
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({
                        "workshop_id": boot.workshop_id.as_str(),
                        "humans": boot.humans.iter().map(|(p, c)| json!({
                            "principal_id": p.as_str(),
                            "channel_id": c.as_str(),
                        })).collect::<Vec<_>>(),
                    }))?
                );
                Ok(())
            }
            ClientAccessCmd::ListRuntimeProfiles => {
                let reg = RuntimeProfileRegistry::load(cfg.deployment_mode)?;
                let items: Vec<_> = reg.profiles.values().collect();
                println!("{}", serde_json::to_string_pretty(&items)?);
                Ok(())
            }
            ClientAccessCmd::IssueEnrollment {
                principal_id,
                ttl_minutes,
            } => {
                let prn = PrincipalId::parse(&principal_id)?;
                let mgr = WorkshopClientSessions::new(store.connection().clone());
                let grant = mgr.issue_enrollment_grant(&prn, ttl_minutes)?;
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({
                        "grant_id": grant.grant_id,
                        "token": grant.token,
                        "expires_at": grant.expires_at,
                    }))?
                );
                Ok(())
            }
            ClientAccessCmd::RevokeDevice {
                principal_id,
                device_id,
            } => {
                let mgr = WorkshopClientSessions::new(store.connection().clone());
                let revoked = mgr.revoke_device(&principal_id, &device_id)?;
                println!("{}", json!({ "revoked": revoked }));
                Ok(())
            }
            ClientAccessCmd::RevokeEnrollment {
                principal_id,
                grant_id,
            } => {
                let mgr = WorkshopClientSessions::new(store.connection().clone());
                let revoked = mgr.revoke_enrollment_grant(&principal_id, &grant_id)?;
                println!("{}", json!({ "revoked": revoked }));
                Ok(())
            }
        },
        WorkshopCmd::Transcript { action } => match action {
            TranscriptCmd::Export { channel_id } => {
                let chn = ChannelId::parse(&channel_id)?;
                let conn = store.connection().lock().unwrap();
                let mut stmt = conn.prepare(
                    "SELECT m.id, m.author_principal_id, p.display_name, m.body, m.created_event_position, m.created_at FROM messages m JOIN principals p ON p.id = m.author_principal_id WHERE m.channel_id = ?1 ORDER BY m.created_event_position ASC",
                )?;
                let rows = stmt.query_map(params![chn.as_str()], |r| {
                    Ok(json!({
                        "message_id": r.get::<_, String>(0)?,
                        "author_principal_id": r.get::<_, String>(1)?,
                        "author_display_name": r.get::<_, String>(2)?,
                        "body": r.get::<_, String>(3)?,
                        "event_position": r.get::<_, i64>(4)?,
                        "created_at": r.get::<_, String>(5)?,
                    }))
                })?;
                for row in rows {
                    println!("{}", serde_json::to_string(&row?)?);
                }
                Ok(())
            }
        },
        WorkshopCmd::IntegrationRoute { action } => match action {
            IntegrationRouteCmd::Status => {
                let conn = store.connection().lock().unwrap();
                let chn: Option<String> = conn
                    .query_row(
                        "SELECT channel_id FROM workshop_integration_routes WHERE source = 'generic' AND route_name = 'default'",
                        [],
                        |r| r.get(0),
                    )
                    .optional()?;
                println!(
                    "{}",
                    json!({ "source": "generic", "route": "default", "channel_id": chn })
                );
                Ok(())
            }
            IntegrationRouteCmd::Set { channel_id } => {
                let chn = ChannelId::parse(&channel_id)?;
                let conn = store.connection().lock().unwrap();
                conn.execute(
                    "INSERT INTO workshop_integration_routes (source, route_name, channel_id) VALUES ('generic', 'default', ?1) ON CONFLICT(source, route_name) DO UPDATE SET channel_id = excluded.channel_id, updated_at = strftime('%Y-%m-%dT%H:%M:%fZ', 'now')",
                    params![chn.as_str()],
                )?;
                println!("{}", json!({ "status": "ok", "channel_id": chn.as_str() }));
                Ok(())
            }
        },
        WorkshopCmd::ModelCatalogue { action } => match action {
            ModelCatalogueCmd::RefreshAll => {
                let mut report = serde_json::Map::new();
                let timeout = Duration::from_secs(cfg.model_catalogue_refresh_timeout_s);
                for backend in SUPPORTED_BACKENDS {
                    let models = discover_models(backend, &cfg.default_provider, timeout)
                        .await
                        .unwrap_or_else(|_| curated_models(backend, &cfg.default_provider));
                    report.insert((*backend).to_string(), json!(models));
                }
                println!("{}", serde_json::to_string_pretty(&report)?);
                Ok(())
            }
            ModelCatalogueCmd::List { backend, provider } => {
                let timeout = Duration::from_secs(cfg.model_catalogue_refresh_timeout_s);
                let models = discover_models(&backend, &provider, timeout)
                    .await
                    .unwrap_or_else(|_| curated_models(&backend, &provider));
                println!("{}", serde_json::to_string_pretty(&models)?);
                Ok(())
            }
        },
    }
}
