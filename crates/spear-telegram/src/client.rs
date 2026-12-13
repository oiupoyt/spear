//! Async Telegram Bot API HTTP client (`reqwest`).

use reqwest::Client;
use reqwest::multipart;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::time::Duration;
use thiserror::Error;

pub const TELEGRAM_MAX_MESSAGE_LEN: usize = 4096;

#[derive(Debug, Error)]
#[error("Telegram API error ({status}): {message}")]
pub struct TelegramApiError {
    pub status: u16,
    pub message: String,
    pub retry_after: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BotCommandDef {
    pub command: String,
    pub description: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct WebhookInfo {
    pub url: String,
    #[serde(default)]
    pub pending_update_count: i64,
    #[serde(default)]
    pub last_error_date: Option<i64>,
    #[serde(default)]
    pub last_error_message: Option<String>,
}

#[derive(Clone)]
pub struct TelegramClient {
    http: Client,
    base_url: String,
    token: String,
}

impl TelegramClient {
    pub fn new(token: impl Into<String>) -> Self {
        Self::with_base_url(token, "https://api.telegram.org")
    }

    pub fn with_base_url(token: impl Into<String>, base_url: impl Into<String>) -> Self {
        let http = Client::builder()
            .timeout(Duration::from_secs(60))
            .build()
            .expect("reqwest client");
        Self {
            http,
            base_url: base_url.into().trim_end_matches('/').to_string(),
            token: token.into(),
        }
    }

    fn url(&self, method: &str) -> String {
        format!("{}/bot{}/{}", self.base_url, self.token, method)
    }

    async fn post_json(&self, method: &str, body: Value) -> Result<Value, TelegramApiError> {
        let resp = self
            .http
            .post(self.url(method))
            .json(&body)
            .send()
            .await
            .map_err(|e| TelegramApiError {
                status: 0,
                message: e.to_string(),
                retry_after: None,
            })?;
        let status = resp.status().as_u16();
        let val: Value = resp.json().await.map_err(|e| TelegramApiError {
            status,
            message: format!("invalid JSON from Telegram {method}: {e}"),
            retry_after: None,
        })?;
        if val.get("ok").and_then(Value::as_bool) != Some(true) {
            let desc = val
                .get("description")
                .and_then(Value::as_str)
                .unwrap_or("Telegram API error")
                .to_string();
            let retry_after = val
                .pointer("/parameters/retry_after")
                .and_then(Value::as_u64);
            return Err(TelegramApiError {
                status,
                message: desc,
                retry_after,
            });
        }
        Ok(val.get("result").cloned().unwrap_or(Value::Null))
    }

    pub async fn get_me(&self) -> Result<Value, TelegramApiError> {
        self.post_json("getMe", json!({})).await
    }

    pub async fn set_my_commands(
        &self,
        commands: &[BotCommandDef],
    ) -> Result<(), TelegramApiError> {
        let _ = self
            .post_json("setMyCommands", json!({ "commands": commands }))
            .await?;
        Ok(())
    }

    pub async fn set_webhook(
        &self,
        url: &str,
        secret_token: &str,
        allowed_updates: &[&str],
    ) -> Result<(), TelegramApiError> {
        let _ = self
            .post_json(
                "setWebhook",
                json!({
                    "url": url,
                    "secret_token": secret_token,
                    "allowed_updates": allowed_updates,
                }),
            )
            .await?;
        Ok(())
    }

    pub async fn delete_webhook(&self) -> Result<(), TelegramApiError> {
        let _ = self.post_json("deleteWebhook", json!({})).await?;
        Ok(())
    }

    pub async fn get_webhook_info(&self) -> Result<WebhookInfo, TelegramApiError> {
        let res = self.post_json("getWebhookInfo", json!({})).await?;
        serde_json::from_value(res).map_err(|e| TelegramApiError {
            status: 200,
            message: e.to_string(),
            retry_after: None,
        })
    }

    pub async fn get_updates(
        &self,
        offset: Option<i64>,
        timeout_secs: u64,
    ) -> Result<Vec<Value>, TelegramApiError> {
        let mut payload = json!({
            "timeout": timeout_secs,
            "allowed_updates": ["message", "callback_query"],
        });
        if let Some(off) = offset {
            payload["offset"] = json!(off);
        }
        let res = self.post_json("getUpdates", payload).await?;
        Ok(res.as_array().cloned().unwrap_or_default())
    }

    pub async fn send_message(
        &self,
        chat_id: i64,
        text: &str,
        reply_markup: Option<Value>,
    ) -> Result<i64, TelegramApiError> {
        let chunks = split_telegram_message(text, TELEGRAM_MAX_MESSAGE_LEN);
        let mut last_id = 0i64;
        for (idx, chunk) in chunks.iter().enumerate() {
            let mut body = json!({
                "chat_id": chat_id,
                "text": chunk,
            });
            if idx + 1 == chunks.len()
                && let Some(ref rm) = reply_markup
            {
                body["reply_markup"] = rm.clone();
            }
            let res = self.post_json("sendMessage", body).await?;
            if let Some(id) = res.get("message_id").and_then(Value::as_i64) {
                last_id = id;
            }
        }
        Ok(last_id)
    }

    pub async fn edit_message_text(
        &self,
        chat_id: i64,
        message_id: i64,
        text: &str,
        reply_markup: Option<Value>,
    ) -> Result<(), TelegramApiError> {
        let clipped: String = text.chars().take(TELEGRAM_MAX_MESSAGE_LEN).collect();
        let mut body = json!({
            "chat_id": chat_id,
            "message_id": message_id,
            "text": clipped,
        });
        if let Some(rm) = reply_markup {
            body["reply_markup"] = rm;
        }
        let _ = self.post_json("editMessageText", body).await?;
        Ok(())
    }

    pub async fn delete_message(
        &self,
        chat_id: i64,
        message_id: i64,
    ) -> Result<(), TelegramApiError> {
        let _ = self
            .post_json(
                "deleteMessage",
                json!({ "chat_id": chat_id, "message_id": message_id }),
            )
            .await?;
        Ok(())
    }

    pub async fn send_chat_action(
        &self,
        chat_id: i64,
        action: &str,
    ) -> Result<(), TelegramApiError> {
        let _ = self
            .post_json(
                "sendChatAction",
                json!({ "chat_id": chat_id, "action": action }),
            )
            .await?;
        Ok(())
    }

    pub async fn answer_callback_query(
        &self,
        callback_query_id: &str,
        text: Option<&str>,
    ) -> Result<(), TelegramApiError> {
        let mut body = json!({ "callback_query_id": callback_query_id });
        if let Some(t) = text {
            body["text"] = json!(t);
        }
        let _ = self.post_json("answerCallbackQuery", body).await?;
        Ok(())
    }

    pub async fn send_voice(
        &self,
        chat_id: i64,
        audio_bytes: Vec<u8>,
        caption: Option<&str>,
    ) -> Result<i64, TelegramApiError> {
        let part = multipart::Part::bytes(audio_bytes)
            .file_name("reply.ogg")
            .mime_str("audio/ogg")
            .unwrap();
        let mut form = multipart::Form::new()
            .text("chat_id", chat_id.to_string())
            .part("voice", part);
        if let Some(c) = caption {
            form = form.text("caption", c.to_string());
        }
        let resp = self
            .http
            .post(self.url("sendVoice"))
            .multipart(form)
            .send()
            .await
            .map_err(|e| TelegramApiError {
                status: 0,
                message: e.to_string(),
                retry_after: None,
            })?;
        let val: Value = resp.json().await.map_err(|e| TelegramApiError {
            status: 200,
            message: e.to_string(),
            retry_after: None,
        })?;
        Ok(val
            .pointer("/result/message_id")
            .and_then(Value::as_i64)
            .unwrap_or(0))
    }

    pub async fn download_file(
        &self,
        file_id: &str,
    ) -> Result<(String, Vec<u8>), TelegramApiError> {
        let info = self
            .post_json("getFile", json!({ "file_id": file_id }))
            .await?;
        let file_path = info
            .get("file_path")
            .and_then(Value::as_str)
            .ok_or_else(|| TelegramApiError {
                status: 404,
                message: "missing file_path in getFile result".into(),
                retry_after: None,
            })?
            .to_string();
        let url = format!("{}/file/bot{}/{}", self.base_url, self.token, file_path);
        let bytes = self
            .http
            .get(&url)
            .send()
            .await
            .map_err(|e| TelegramApiError {
                status: 0,
                message: e.to_string(),
                retry_after: None,
            })?
            .bytes()
            .await
            .map_err(|e| TelegramApiError {
                status: 0,
                message: e.to_string(),
                retry_after: None,
            })?;
        Ok((file_path, bytes.to_vec()))
    }
}

pub fn split_telegram_message(text: &str, max_chars: usize) -> Vec<String> {
    if text.is_empty() {
        return vec![String::new()];
    }
    let total = text.chars().count();
    if total <= max_chars {
        return vec![text.to_string()];
    }
    let mut chunks = Vec::new();
    let mut start = 0usize;
    let chars: Vec<char> = text.chars().collect();
    while start < chars.len() {
        let end = (start + max_chars).min(chars.len());
        if end == chars.len() {
            chunks.push(chars[start..end].iter().collect());
            break;
        }
        let mut split = end;
        for i in (start..end).rev() {
            if chars[i] == '\n' {
                split = i + 1;
                break;
            }
        }
        if split == start || end - split > max_chars / 2 {
            split = end;
            for i in (start..end).rev() {
                if chars[i].is_whitespace() {
                    split = i + 1;
                    break;
                }
            }
        }
        if split <= start {
            split = end;
        }
        chunks.push(chars[start..split].iter().collect());
        start = split;
    }
    chunks
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn splits_long_unicode_messages_cleanly() {
        let line = "こんにちは world!\n".repeat(400);
        let chunks = split_telegram_message(&line, TELEGRAM_MAX_MESSAGE_LEN);
        assert!(chunks.len() >= 2);
        for c in &chunks {
            assert!(c.chars().count() <= TELEGRAM_MAX_MESSAGE_LEN);
        }
        assert_eq!(chunks.concat(), line);
    }
}
