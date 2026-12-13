//! Daemon supervisor orchestrating store, Workshop, HTTP integrations, scheduler, backups, and optional Telegram.

use anyhow::Result;
use chrono::{Duration as ChronoDuration, Utc};
use spear_backends::pool::SubprocessPool;
use spear_core::config::{DeploymentMode, load_config};
use spear_core::domain::{OpaqueId, RuntimeProfileId};
use spear_core::internal_api::InternalAPIAuth;
use spear_integrations::services::ServiceRegistry;
use spear_integrations::webhook::{WebhookState, start_http_servers};
use spear_memory::backup::run_memory_backup;
use spear_memory::vector_store::MemoryStore;
use spear_store::event_store::WorkshopEventStore;
use spear_store::sessions::SessionStore;
use spear_workshop::bootstrap::{BootstrapHuman, ensure_workshop_bootstrapped};
use spear_workshop::client_api::{WorkshopApiState, workshop_router};
use spear_workshop::client_sessions::WorkshopClientSessions;
use spear_workshop::execution::ExecutionCoordinator;
use spear_workshop::runtime_profiles::RuntimeProfileRegistry;
use spear_workshop::scheduler::WorkshopScheduler;
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::sync::watch;
use tracing::{info, warn};

pub async fn run_daemon() -> Result<()> {
    let cfg = load_config()?;
    info!(
        "Spear starting (model={}, backend={}, adapters={:?})",
        cfg.default_model, cfg.default_backend, cfg.enabled_adapters
    );

    let services_reg = ServiceRegistry::new();
    let services_path = if cfg.deployment_mode == DeploymentMode::Protected {
        Path::new("/etc/spear/services.yaml").to_path_buf()
    } else {
        cfg.project_root.join("services.yaml")
    };
    if let Err(e) = services_reg.load_file(&services_path) {
        warn!("Failed loading services.yaml: {e}");
    }

    let store = WorkshopEventStore::open(&cfg.session_db_path)?;
    let sessions = SessionStore::from_connection(store.connection().clone())?;
    let runtime_profiles = RuntimeProfileRegistry::load(cfg.deployment_mode)?;

    let mut humans = Vec::new();
    if cfg.telegram_enabled() {
        for user in cfg.user_configs.values() {
            humans.push(BootstrapHuman {
                display_name: user.name.clone(),
                role: user.role.clone(),
                transport: "telegram".into(),
                external_subject: user.telegram_id.to_string(),
                external_channel_id: user.telegram_id.to_string(),
                runtime_profile_id: user
                    .runtime_profile_id
                    .as_deref()
                    .and_then(|s| RuntimeProfileId::parse(s).ok()),
                handle: user.github.clone(),
            });
        }
    }
    if humans.is_empty() {
        humans.push(BootstrapHuman {
            display_name: "Operator".into(),
            role: "admin".into(),
            transport: "workshop".into(),
            external_subject: "operator".into(),
            external_channel_id: "dm_operator".into(),
            runtime_profile_id: None,
            handle: Some("operator".into()),
        });
    }
    let boot = ensure_workshop_bootstrapped(&store, "Spear", &humans, None)?;
    info!(
        "Workshop ready (workshop_id={}, humans={})",
        boot.workshop_id,
        boot.humans.len()
    );

    let memory = if cfg.memory_enabled {
        match MemoryStore::open(&cfg.data_dir, None) {
            Ok(m) => Some(m),
            Err(e) => {
                warn!("Memory store initialization failed: {e}");
                None
            }
        }
    } else {
        None
    };

    let allowed_services_by_profile: BTreeMap<RuntimeProfileId, BTreeSet<String>> =
        runtime_profiles
            .profiles
            .keys()
            .filter_map(|k| RuntimeProfileId::parse(k).ok())
            .map(|id| {
                let names: BTreeSet<String> = services_reg
                    .available_services()
                    .into_iter()
                    .map(|s| s.name)
                    .collect();
                (id, names)
            })
            .collect();
    let internal_auth = Arc::new(Mutex::new(InternalAPIAuth::new(
        allowed_services_by_profile,
    )));

    let pool = SubprocessPool::new(cfg.clone());
    let coordinator = ExecutionCoordinator::new(
        store.clone(),
        pool.clone(),
        cfg.clone(),
        internal_auth.clone(),
    );
    let recovered = coordinator.recover_expired().unwrap_or(0);
    if recovered > 0 {
        info!("Recovered {recovered} expired run attempt(s)");
    }

    let scheduler = WorkshopScheduler::new(store.connection().clone());
    let _ = scheduler.recover_interrupted_firings();

    let workshop_router_opt = if cfg.workshop_enabled() {
        let client_sessions = WorkshopClientSessions::new(store.connection().clone());
        let api_state = WorkshopApiState {
            config: cfg.clone(),
            store: store.clone(),
            sessions: sessions.clone(),
            client_sessions,
            coordinator: coordinator.clone(),
            pool: pool.clone(),
            scheduler: scheduler.clone(),
            memory: memory.clone(),
            runtime_profiles,
            enrollment_limiter: Arc::new(Mutex::new(Vec::<Instant>::new())),
        };
        Some(workshop_router(api_state))
    } else {
        None
    };

    let webhook_state = WebhookState::new(
        cfg.clone(),
        store.clone(),
        sessions.clone(),
        coordinator.clone(),
        pool.clone(),
        scheduler.clone(),
        memory.clone(),
        internal_auth,
        services_reg,
    );

    let (shutdown_tx, shutdown_rx) = watch::channel(false);

    #[cfg(feature = "telegram")]
    let mut telegram_tasks: Vec<tokio::task::JoinHandle<()>> = Vec::new();
    #[cfg(feature = "telegram")]
    let telegram_router_opt = if cfg.telegram_enabled() {
        if let Some(token) = cfg.telegram_bot_token.clone() {
            use spear_telegram::adapter::{
                TelegramWebhookState, run_polling_loop, run_webhook_queue_worker,
                telegram_webhook_router,
            };
            use spear_telegram::client::TelegramClient;
            use spear_telegram::commands::TelegramBotContext;
            use spear_telegram::delivery_worker::TelegramDeliveryWorker;
            use std::sync::atomic::AtomicBool;

            let tg_client = TelegramClient::new(token);
            let tg_ctx = TelegramBotContext::new(
                cfg.clone(),
                tg_client.clone(),
                store.clone(),
                sessions.clone(),
                coordinator.clone(),
                pool.clone(),
                scheduler.clone(),
                memory.clone(),
                Some(webhook_state.clone()),
            );

            let worker = TelegramDeliveryWorker::new(
                tg_client,
                cfg.clone(),
                store.clone(),
                sessions.clone(),
            );
            telegram_tasks.push(tokio::spawn(worker.run_until_stopped(shutdown_rx.clone())));

            if let Some(secret) = cfg
                .telegram_webhook_secret
                .clone()
                .filter(|_| cfg.telegram_webhook_url.is_some())
            {
                let wh_state = TelegramWebhookState {
                    ctx: tg_ctx.clone(),
                    webhook_secret: secret,
                    active_worker: Arc::new(AtomicBool::new(false)),
                };
                telegram_tasks.push(tokio::spawn(run_webhook_queue_worker(
                    tg_ctx,
                    shutdown_rx.clone(),
                )));
                Some(telegram_webhook_router(wh_state))
            } else {
                telegram_tasks.push(tokio::spawn(run_polling_loop(tg_ctx, shutdown_rx.clone())));
                None
            }
        } else {
            warn!("TELEGRAM adapter enabled but TELEGRAM_BOT_TOKEN not set");
            None
        }
    } else {
        None
    };

    #[cfg(not(feature = "telegram"))]
    let telegram_router_opt = None;

    let server_handles =
        start_http_servers(webhook_state, workshop_router_opt, telegram_router_opt).await?;

    // Background nightly memory backup loop
    let data_dir_backup = cfg.data_dir.clone();
    let mut backup_shutdown = shutdown_rx.clone();
    let backup_task = tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = tokio::time::sleep(Duration::from_secs(86400)) => {
                    let _ = run_memory_backup(&data_dir_backup);
                }
                _ = backup_shutdown.changed() => {
                    if *backup_shutdown.borrow() {
                        break;
                    }
                }
            }
        }
    });

    // Optional file cleanup loop
    let cleanup_task = if cfg.file_retention_days > 0 {
        let files_dir = cfg.data_dir.join("files");
        let retention = cfg.file_retention_days as i64;
        let mut clean_shutdown = shutdown_rx.clone();
        Some(tokio::spawn(async move {
            loop {
                if files_dir.is_dir() {
                    let cutoff = Utc::now() - ChronoDuration::days(retention);
                    if let Ok(entries) = std::fs::read_dir(&files_dir) {
                        for e in entries.flatten() {
                            if let Ok(meta) = e.metadata()
                                && meta.is_file()
                                && let Ok(mtime) = meta.modified()
                            {
                                let dt: chrono::DateTime<Utc> = mtime.into();
                                if dt < cutoff {
                                    let _ = std::fs::remove_file(e.path());
                                }
                            }
                        }
                    }
                }
                tokio::select! {
                    _ = tokio::time::sleep(Duration::from_secs(3600)) => {}
                    _ = clean_shutdown.changed() => {
                        if *clean_shutdown.borrow() {
                            break;
                        }
                    }
                }
            }
        }))
    } else {
        None
    };

    info!("Spear is running. Press Ctrl+C or send SIGTERM to stop.");
    wait_for_shutdown_signal().await;
    info!("Shutdown signal received; draining...");
    let _ = shutdown_tx.send(true);

    server_handles.stop().await;
    let _ = backup_task.await;
    if let Some(t) = cleanup_task {
        let _ = t.await;
    }
    #[cfg(feature = "telegram")]
    for t in telegram_tasks {
        let _ = t.await;
    }
    info!("Spear stopped cleanly.");
    Ok(())
}

async fn wait_for_shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        let mut sigterm =
            signal(SignalKind::terminate()).expect("failed installing SIGTERM handler");
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = sigterm.recv() => {}
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}
