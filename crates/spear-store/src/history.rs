//! Per-channel JSONL conversation logging and fail-closed transcript provenance lookup.

use chrono::{DateTime, Duration, Utc};
use rusqlite::{Connection, OpenFlags, OptionalExtension, params};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use thiserror::Error;

const MAX_RECENT_MESSAGES: usize = 20;
const MAX_CHARS_PER_MESSAGE: usize = 500;
const SYNTHETIC_ASSISTANT_MARKERS: &[&str] = &["[stopped by user]", "[no response]"];

#[derive(Debug, Error)]
pub enum HistoryError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("SQLite error: {0}")]
    Sqlite(#[from] rusqlite::Error),
    #[error("{0}")]
    InvalidPath(String),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LogEntry {
    pub ts: String,
    pub date: String,
    pub chat_id: i64,
    pub direction: String,
    pub text: String,
    pub sha256: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JsonlRecord {
    pub ts: String,
    pub dir: String,
    #[serde(default)]
    pub chat_id: Option<i64>,
    #[serde(default)]
    pub text: String,
    #[serde(default)]
    pub media: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TranscriptTurn {
    pub dir: String,
    pub ts: String,
    pub text: String,
    pub is_target: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TranscriptLookup {
    pub status: String,
    pub turns: Vec<TranscriptTurn>,
    pub detail: Option<String>,
}

pub fn sha256_hex(text: &str) -> String {
    let mut h = Sha256::new();
    h.update(text.as_bytes());
    hex::encode(h.finalize())
}

#[derive(Clone, Default)]
pub struct HistoryStore {
    history_root: PathBuf,
    namespaces: BTreeMap<i64, String>,
}

impl HistoryStore {
    pub fn new(data_dir: &Path) -> Self {
        Self {
            history_root: data_dir.join("history"),
            namespaces: BTreeMap::new(),
        }
    }

    pub fn configure_namespaces(&mut self, map: BTreeMap<i64, String>) {
        self.namespaces = map;
    }

    pub fn user_dir(&self, chat_id: i64) -> PathBuf {
        let ns = self
            .namespaces
            .get(&chat_id)
            .cloned()
            .unwrap_or_else(|| chat_id.to_string());
        self.history_root.join(ns)
    }

    fn ensure_private_dir(&self, dir: &Path) -> Result<(), HistoryError> {
        if let Some(parent) = dir.parent() {
            fs::create_dir_all(parent)?;
            let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o711));
        }
        fs::create_dir_all(dir)?;
        let meta = fs::symlink_metadata(dir)?;
        if meta.file_type().is_symlink() {
            return Err(HistoryError::InvalidPath(format!(
                "refusing symlinked history directory {}",
                dir.display()
            )));
        }
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
        Ok(())
    }

    pub fn log_message(
        &self,
        chat_id: i64,
        direction: &str,
        text: &str,
        media: Option<&str>,
        now: Option<DateTime<Utc>>,
    ) -> Result<LogEntry, HistoryError> {
        let now = now.unwrap_or_else(Utc::now);
        let date = now.format("%Y-%m-%d").to_string();
        let ts = now.to_rfc3339_opts(chrono::SecondsFormat::Micros, true);
        let dir = self.user_dir(chat_id);
        self.ensure_private_dir(&dir)?;

        let file_path = dir.join(format!("{date}.jsonl"));
        if file_path.exists() && fs::symlink_metadata(&file_path)?.file_type().is_symlink() {
            return Err(HistoryError::InvalidPath(format!(
                "refusing symlinked history file {}",
                file_path.display()
            )));
        }
        let rec = JsonlRecord {
            ts: ts.clone(),
            dir: direction.to_string(),
            chat_id: Some(chat_id),
            text: text.to_string(),
            media: media.map(str::to_string),
        };
        let line = serde_json::to_string(&rec)?;

        let mut opts = OpenOptions::new();
        opts.create(true)
            .append(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW);
        let mut f = opts.open(&file_path)?;
        writeln!(f, "{line}")?;
        let _ = fs::set_permissions(&file_path, fs::Permissions::from_mode(0o600));

        Ok(LogEntry {
            ts,
            date,
            chat_id,
            direction: direction.to_string(),
            text: text.to_string(),
            sha256: sha256_hex(text),
        })
    }

    fn read_records_newest_first(
        &self,
        chat_id: i64,
    ) -> Result<Vec<(String, JsonlRecord)>, HistoryError> {
        let dir = self.user_dir(chat_id);
        if !dir.is_dir() {
            return Ok(Vec::new());
        }
        let mut files: Vec<PathBuf> = fs::read_dir(&dir)?
            .filter_map(|e| e.ok().map(|ent| ent.path()))
            .filter(|p| p.extension().and_then(|s| s.to_str()) == Some("jsonl"))
            .collect();
        files.sort();
        files.reverse();

        let mut records = Vec::new();
        for path in files {
            let f = fs::File::open(&path)?;
            let reader = BufReader::new(f);
            let mut file_recs = Vec::new();
            for line in reader.lines() {
                let line = line?;
                if line.trim().is_empty() {
                    continue;
                }
                if let Ok(rec) = serde_json::from_str::<JsonlRecord>(&line)
                    && rec.chat_id == Some(chat_id)
                {
                    file_recs.push((path.to_string_lossy().into_owned(), rec));
                }
            }
            file_recs.reverse();
            records.extend(file_recs);
        }
        Ok(records)
    }

    pub fn get_recent_history(
        &self,
        chat_id: i64,
        max_messages: Option<usize>,
    ) -> Vec<JsonlRecord> {
        let limit = max_messages.unwrap_or(MAX_RECENT_MESSAGES);
        let Ok(records) = self.read_records_newest_first(chat_id) else {
            return Vec::new();
        };
        let mut out: Vec<JsonlRecord> = records
            .into_iter()
            .take(limit)
            .map(|(_, mut rec)| {
                if rec.text.chars().count() > MAX_CHARS_PER_MESSAGE {
                    let truncated: String = rec.text.chars().take(MAX_CHARS_PER_MESSAGE).collect();
                    rec.text = format!("{truncated}...");
                }
                rec
            })
            .collect();
        out.reverse();
        out
    }

    pub fn get_recent_pairs(&self, chat_id: i64, n: usize) -> Vec<(String, String)> {
        if n == 0 {
            return Vec::new();
        }
        let Ok(mut records) = self.read_records_newest_first(chat_id) else {
            return Vec::new();
        };
        records.reverse();

        let mut pairs = Vec::new();
        let mut pending_user: Option<String> = None;
        for (_, rec) in records {
            let text = rec.text.trim().to_string();
            if text.is_empty() {
                continue;
            }
            if rec.dir == "user" || rec.dir == "in" {
                pending_user = Some(text);
            } else if rec.dir == "assistant" || rec.dir == "out" {
                if SYNTHETIC_ASSISTANT_MARKERS.contains(&text.as_str())
                    || text.starts_with("[error:")
                {
                    pending_user = None;
                    continue;
                }
                if let Some(u) = pending_user.take() {
                    pairs.push((u, text));
                }
            }
        }
        if pairs.len() > n {
            pairs.split_off(pairs.len() - n)
        } else {
            pairs
        }
    }

    /// Fail-closed provenance verification against canonical `spear.db` or JSONL day files.
    pub fn fetch_transcript_context(
        &self,
        db_path: Option<&Path>,
        metadata: &BTreeMap<String, String>,
        expected_principal_id: Option<&str>,
        before: usize,
        after: usize,
    ) -> TranscriptLookup {
        if let Some(run_id) = metadata.get("workshop_run_id") {
            let Some(db) = db_path else {
                return TranscriptLookup {
                    status: "canonical_missing".into(),
                    turns: Vec::new(),
                    detail: Some("database path unavailable".into()),
                };
            };
            return fetch_canonical_transcript(db, run_id, metadata, expected_principal_id);
        }

        let Some(chat_s) = metadata.get("source_chat_id") else {
            return TranscriptLookup {
                status: "legacy".into(),
                turns: Vec::new(),
                detail: None,
            };
        };
        let Ok(chat_id) = chat_s.parse::<i64>() else {
            return TranscriptLookup {
                status: "provenance_invalid".into(),
                turns: Vec::new(),
                detail: Some("invalid source_chat_id".into()),
            };
        };
        let Some(source_date) = metadata.get("source_date") else {
            return TranscriptLookup {
                status: "legacy".into(),
                turns: Vec::new(),
                detail: None,
            };
        };
        let Some(source_user_ts) = metadata.get("source_user_ts") else {
            return TranscriptLookup {
                status: "legacy".into(),
                turns: Vec::new(),
                detail: None,
            };
        };

        let Ok(day) = chrono::NaiveDate::parse_from_str(source_date, "%Y-%m-%d") else {
            return TranscriptLookup {
                status: "provenance_invalid".into(),
                turns: Vec::new(),
                detail: Some("invalid source_date".into()),
            };
        };

        let dir = self.user_dir(chat_id);
        let mut all_recs = Vec::new();
        let mut any_file = false;
        for offset in [-1i64, 0, 1] {
            let d = day + Duration::days(offset);
            let p = dir.join(format!("{}.jsonl", d.format("%Y-%m-%d")));
            if !p.is_file() {
                continue;
            }
            any_file = true;
            let Ok(f) = fs::File::open(&p) else {
                return TranscriptLookup {
                    status: "unreadable".into(),
                    turns: Vec::new(),
                    detail: Some(format!("could not read {}", p.display())),
                };
            };
            for line in BufReader::new(f).lines().map_while(Result::ok) {
                if let Ok(rec) = serde_json::from_str::<JsonlRecord>(&line)
                    && rec.chat_id == Some(chat_id)
                {
                    all_recs.push(rec);
                }
            }
        }
        if !any_file {
            return TranscriptLookup {
                status: "file_missing".into(),
                turns: Vec::new(),
                detail: None,
            };
        }

        let Some(idx) = all_recs.iter().position(|r| r.ts == *source_user_ts) else {
            return TranscriptLookup {
                status: "ts_not_found".into(),
                turns: Vec::new(),
                detail: None,
            };
        };
        if let Some(expected_hash) = metadata.get("source_user_text_sha256")
            && sha256_hex(&all_recs[idx].text) != *expected_hash
        {
            return TranscriptLookup {
                status: "hash_mismatch".into(),
                turns: Vec::new(),
                detail: None,
            };
        }

        let start = idx.saturating_sub(before);
        let end = (idx + 1 + after).min(all_recs.len());
        let turns = all_recs[start..end]
            .iter()
            .enumerate()
            .map(|(i, rec)| TranscriptTurn {
                dir: rec.dir.clone(),
                ts: rec.ts.clone(),
                text: rec.text.clone(),
                is_target: (start + i) == idx,
            })
            .collect();
        TranscriptLookup {
            status: "ok".into(),
            turns,
            detail: None,
        }
    }
}

fn fetch_canonical_transcript(
    db_path: &Path,
    run_id: &str,
    metadata: &BTreeMap<String, String>,
    expected_principal_id: Option<&str>,
) -> TranscriptLookup {
    let Ok(conn) = Connection::open_with_flags(
        db_path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_URI,
    ) else {
        return TranscriptLookup {
            status: "canonical_missing".into(),
            turns: Vec::new(),
            detail: Some("could not open database read-only".into()),
        };
    };
    let _ = conn.execute_batch("PRAGMA query_only=ON;");

    let row: Option<(String, String, Option<String>)> = conn
        .query_row(
            "SELECT requested_by_principal_id, inbound_message_id, result_message_id FROM runs WHERE id = ?1",
            params![run_id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .optional()
        .unwrap_or(None);

    let Some((req_principal, inbound_id, result_id)) = row else {
        return TranscriptLookup {
            status: "canonical_missing".into(),
            turns: Vec::new(),
            detail: None,
        };
    };

    if let Some(expected) = expected_principal_id
        && expected != req_principal
    {
        return TranscriptLookup {
            status: "principal_mismatch".into(),
            turns: Vec::new(),
            detail: None,
        };
    }
    if let Some(src_id) = metadata.get("workshop_source_message_id")
        && *src_id != inbound_id
    {
        return TranscriptLookup {
            status: "provenance_invalid".into(),
            turns: Vec::new(),
            detail: None,
        };
    }

    let mut turns = Vec::new();
    if let Ok(Some((body, ts))) = conn
        .query_row(
            "SELECT body, created_at FROM messages WHERE id = ?1",
            params![inbound_id],
            |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)),
        )
        .optional()
    {
        turns.push(TranscriptTurn {
            dir: "user".into(),
            ts,
            text: body,
            is_target: true,
        });
    }
    if let Some(res_id) = result_id
        && let Ok(Some((body, ts))) = conn
            .query_row(
                "SELECT body, created_at FROM messages WHERE id = ?1",
                params![res_id],
                |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)),
            )
            .optional()
    {
        turns.push(TranscriptTurn {
            dir: "assistant".into(),
            ts,
            text: body,
            is_target: false,
        });
    }
    TranscriptLookup {
        status: "ok".into(),
        turns,
        detail: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn logs_pairs_and_verifies_provenance() {
        let dir = TempDir::new().unwrap();
        let store = HistoryStore::new(dir.path());
        let e1 = store
            .log_message(42, "user", "Hello Spear", None, None)
            .unwrap();
        let _e2 = store
            .log_message(42, "assistant", "Hello back!", None, None)
            .unwrap();

        let pairs = store.get_recent_pairs(42, 5);
        assert_eq!(pairs, vec![("Hello Spear".into(), "Hello back!".into())]);

        let mut meta = BTreeMap::new();
        meta.insert("source_chat_id".into(), "42".into());
        meta.insert("source_date".into(), e1.date);
        meta.insert("source_user_ts".into(), e1.ts);
        meta.insert("source_user_text_sha256".into(), e1.sha256);

        let lookup = store.fetch_transcript_context(None, &meta, None, 1, 1);
        assert_eq!(lookup.status, "ok");
        assert_eq!(lookup.turns.len(), 2);
        assert!(lookup.turns[0].is_target);
    }
}
