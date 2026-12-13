//! Outbox delivery worker dispatching queued Telegram fragments & TTS voice replies.

use crate::client::TelegramClient;
use rusqlite::{OptionalExtension, params};
use spear_core::config::Config;
use spear_integrations::tts::{DEFAULT_VOICE, synthesize_speech};
use spear_store::event_store::WorkshopEventStore;
use spear_store::sessions::SessionStore;
use spear_workshop::delivery::DeliveryOutbox;
use std::time::Duration;
use tokio::sync::watch;
use tracing::{info, warn};

pub struct TelegramDeliveryWorker {
    client: TelegramClient,
    config: Config,
    store: WorkshopEventStore,
    sessions: SessionStore,
    outbox: DeliveryOutbox,
    worker_id: String,
}

impl TelegramDeliveryWorker {
    pub fn new(
        client: TelegramClient,
        config: Config,
        store: WorkshopEventStore,
        sessions: SessionStore,
    ) -> Self {
        let outbox = DeliveryOutbox::new(store.connection().clone());
        Self {
            client,
            config,
            store,
            sessions,
            outbox,
            worker_id: format!("tg-worker-{}", std::process::id()),
        }
    }

    pub async fn run_until_stopped(self, mut shutdown: watch::Receiver<bool>) {
        let _ = self.outbox.recover_expired_leases();
        let _ = self.outbox.ensure_active_epoch();
        info!(
            "Telegram outbox delivery worker started ({})",
            self.worker_id
        );
        loop {
            if *shutdown.borrow() {
                break;
            }
            match self.deliver_one().await {
                Ok(true) => continue,
                Ok(false) => {}
                Err(e) => warn!("Telegram delivery worker error: {e}"),
            }
            tokio::select! {
                _ = tokio::time::sleep(Duration::from_millis(500)) => {}
                _ = shutdown.changed() => {
                    if *shutdown.borrow() {
                        break;
                    }
                }
            }
        }
    }

    pub async fn deliver_one(&self) -> anyhow::Result<bool> {
        let Some((item, fragments)) = self.outbox.claim_next(&self.worker_id, Some("telegram"))?
        else {
            return Ok(false);
        };

        let chat_id_str: Option<String> = {
            let conn = self.store.connection().lock().unwrap();
            conn.query_row(
                "SELECT external_channel_id FROM channel_bindings WHERE id = ?1 AND transport = 'telegram'",
                params![item.channel_binding_id],
                |r| r.get(0),
            )
            .optional()?
        };
        let Some(chat_id) = chat_id_str.and_then(|s| s.parse::<i64>().ok()) else {
            self.outbox
                .fail_or_retry(&item, "missing_telegram_binding", Some(30))?;
            return Ok(true);
        };

        let combined: String = fragments
            .iter()
            .map(|f| f.body.as_str())
            .collect::<Vec<_>>()
            .join("\n");
        if combined.trim().is_empty() {
            self.outbox.complete_succeeded(&item)?;
            return Ok(true);
        }

        let voice_enabled = self.config.tts_enabled
            && self
                .sessions
                .get_setting(&format!("voice_mode:{chat_id}"))
                .ok()
                .flatten()
                .as_deref()
                == Some("on");

        let mut sent_ok = true;
        let mut err_code = String::new();
        if voice_enabled && combined.len() <= 3000 {
            let voice = self
                .sessions
                .get_setting(&format!("voice_name:{chat_id}"))
                .ok()
                .flatten()
                .unwrap_or_else(|| DEFAULT_VOICE.to_string());
            if let Ok(ogg) =
                synthesize_speech(&combined, &self.config.piper_model_dir, &voice).await
                && self.client.send_voice(chat_id, ogg, None).await.is_ok()
            {
                self.outbox.complete_succeeded(&item)?;
                return Ok(true);
            }
        }

        if let Err(e) = self.client.send_message(chat_id, &combined, None).await {
            sent_ok = false;
            err_code = format!("telegram_send_{}", e.status);
            warn!("Telegram outbox delivery {} failed: {}", item.id, e);
        }

        if sent_ok {
            self.outbox.complete_succeeded(&item)?;
        } else {
            self.outbox.fail_or_retry(&item, &err_code, None)?;
        }
        Ok(true)
    }
}
