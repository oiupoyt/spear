//! Pure-Rust SQLite-backed 384-dim semantic vector store, embedder, and scoped recall.

use async_trait::async_trait;
use chrono::Utc;
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use spear_core::prompt_utils::render_untrusted_json_block;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use thiserror::Error;
use uuid::Uuid;

pub const EMBEDDING_DIMS: usize = 384;
pub const SEARCH_OVERFETCH: usize = 20;
pub const SCOPED_GLOBAL_ROW_CAP_WHEN_PROJECT: usize = 5;
pub const UNKNOWN_SPEAKER_WEIGHT: f64 = 0.8;

pub const USER_VISIBLE_SOURCES: &[&str] = &["extracted", "episode", "migration", "explicit"];
pub const FACT_BUCKET_SOURCES: &[&str] = &["extracted", "migration", "explicit"];

pub fn speaker_weight(speaker: &str) -> f64 {
    match speaker {
        "user" => 0.85,
        "assistant" => 0.8,
        "episode_summary" => 0.85,
        _ => UNKNOWN_SPEAKER_WEIGHT,
    }
}

#[derive(Debug, Error)]
pub enum MemoryError {
    #[error("SQLite error: {0}")]
    Sqlite(#[from] rusqlite::Error),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("Embedding error: {0}")]
    Embedding(String),
    #[error("{0}")]
    Validation(String),
}

#[async_trait]
pub trait Embedder: Send + Sync {
    fn dims(&self) -> usize;
    async fn embed(&self, text: &str) -> Result<Vec<f32>, MemoryError>;
}

/// Pure-Rust offline 384-dim feature-hashed word + char-trigram embedder.
/// Deterministic, zero-dependency, and guarantees exact 384-dim unit vectors.
#[derive(Debug, Default, Clone)]
pub struct DeterministicLocalEmbedder;

impl DeterministicLocalEmbedder {
    pub fn embed_sync(&self, text: &str) -> Vec<f32> {
        let mut vec = vec![0.0f32; EMBEDDING_DIMS];
        let lower = text.to_lowercase();
        for token in lower.split(|c: char| !c.is_alphanumeric()) {
            if token.is_empty() {
                continue;
            }
            let idx = fnv1a_hash(token.as_bytes()) as usize % EMBEDDING_DIMS;
            vec[idx] += 1.0;
            let chars: Vec<char> = token.chars().collect();
            if chars.len() >= 3 {
                for w in chars.windows(3) {
                    let s: String = w.iter().collect();
                    let tidx = fnv1a_hash(s.as_bytes()) as usize % EMBEDDING_DIMS;
                    vec[tidx] += 0.5;
                }
            }
        }
        l2_normalize(&mut vec);
        vec
    }
}

#[async_trait]
impl Embedder for DeterministicLocalEmbedder {
    fn dims(&self) -> usize {
        EMBEDDING_DIMS
    }

    async fn embed(&self, text: &str) -> Result<Vec<f32>, MemoryError> {
        Ok(self.embed_sync(text))
    }
}

/// Optional HTTP embedder (Ollama / OpenAI-compatible embeddings API).
pub struct HttpEmbedder {
    client: reqwest::Client,
    endpoint: String,
    model: String,
    api_key: Option<String>,
    fallback: DeterministicLocalEmbedder,
}

impl HttpEmbedder {
    pub fn new(
        endpoint: impl Into<String>,
        model: impl Into<String>,
        api_key: Option<String>,
    ) -> Self {
        Self {
            client: reqwest::Client::new(),
            endpoint: endpoint.into(),
            model: model.into(),
            api_key,
            fallback: DeterministicLocalEmbedder,
        }
    }
}

#[async_trait]
impl Embedder for HttpEmbedder {
    fn dims(&self) -> usize {
        EMBEDDING_DIMS
    }

    async fn embed(&self, text: &str) -> Result<Vec<f32>, MemoryError> {
        let mut req = self.client.post(&self.endpoint).json(&serde_json::json!({
            "model": self.model,
            "input": text,
            "prompt": text
        }));
        if let Some(ref k) = self.api_key {
            req = req.bearer_auth(k);
        }
        if let Ok(resp) = req.send().await
            && resp.status().is_success()
            && let Ok(val) = resp.json::<Value>().await
        {
            let arr = val
                .pointer("/data/0/embedding")
                .or_else(|| val.get("embedding"))
                .and_then(Value::as_array);
            if let Some(items) = arr {
                let mut v: Vec<f32> = items
                    .iter()
                    .filter_map(|x| x.as_f64().map(|f| f as f32))
                    .collect();
                if v.len() == EMBEDDING_DIMS {
                    l2_normalize(&mut v);
                    return Ok(v);
                }
            }
        }
        Ok(self.fallback.embed_sync(text))
    }
}

fn fnv1a_hash(bytes: &[u8]) -> u64 {
    let mut hash = 0xcbf29ce484222325u64;
    for b in bytes {
        hash ^= u64::from(*b);
        hash = hash.wrapping_mul(0x100000001b3);
    }
    hash
}

fn l2_normalize(vec: &mut [f32]) {
    let norm: f32 = vec.iter().map(|x| x * x).sum::<f32>().sqrt();
    if norm > 1e-12 {
        for x in vec.iter_mut() {
            *x /= norm;
        }
    }
}

pub fn cosine_similarity(a: &[f32], b: &[f32]) -> f64 {
    if a.len() != b.len() || a.is_empty() {
        return 0.0;
    }
    let mut dot = 0.0f64;
    let mut na = 0.0f64;
    let mut nb = 0.0f64;
    for (x, y) in a.iter().zip(b.iter()) {
        let xf = f64::from(*x);
        let yf = f64::from(*y);
        dot += xf * yf;
        na += xf * xf;
        nb += yf * yf;
    }
    let denom = na.sqrt() * nb.sqrt();
    if denom <= 1e-12 { 0.0 } else { dot / denom }
}

fn encode_f32_blob(vec: &[f32]) -> Vec<u8> {
    let mut buf = Vec::with_capacity(vec.len() * 4);
    for f in vec {
        buf.extend_from_slice(&f.to_le_bytes());
    }
    buf
}

fn decode_f32_blob(blob: &[u8]) -> Vec<f32> {
    blob.as_chunks::<4>()
        .0
        .iter()
        .map(|c| f32::from_le_bytes([c[0], c[1], c[2], c[3]]))
        .collect()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MemoryRecord {
    pub id: String,
    pub user_id: String,
    pub content: String,
    pub memory_type: String,
    pub source: String,
    pub speaker: String,
    pub confidence: f64,
    pub scope: String,
    pub scope_source: String,
    pub project_id: Option<String>,
    pub tags: Vec<String>,
    pub metadata: BTreeMap<String, Value>,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MemorySearchHit {
    pub record: MemoryRecord,
    pub raw_score: f64,
    pub adjusted_score: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MemoryStats {
    pub total: usize,
    pub facts: usize,
    pub episodes: usize,
    pub by_source: BTreeMap<String, usize>,
    pub by_scope: BTreeMap<String, usize>,
    pub avg_confidence: Option<f64>,
}

#[derive(Clone)]
pub struct MemoryStore {
    conn: Arc<Mutex<Connection>>,
    embedder: Arc<dyn Embedder>,
    store_dir: PathBuf,
}

impl MemoryStore {
    pub fn open(data_dir: &Path, embedder: Option<Arc<dyn Embedder>>) -> Result<Self, MemoryError> {
        let store_dir = data_dir.join("memory");
        fs::create_dir_all(&store_dir)?;
        let _ = fs::set_permissions(&store_dir, fs::Permissions::from_mode(0o700));
        let db_path = store_dir.join("spear_vectors.db");
        let conn = Connection::open(&db_path)?;
        let _ = fs::set_permissions(&db_path, fs::Permissions::from_mode(0o600));
        conn.execute_batch(
            r#"
            PRAGMA journal_mode=WAL;
            PRAGMA busy_timeout=5000;
            CREATE TABLE IF NOT EXISTS spear_memories (
                id TEXT PRIMARY KEY,
                user_id TEXT NOT NULL,
                content TEXT NOT NULL,
                embedding BLOB NOT NULL,
                memory_type TEXT NOT NULL DEFAULT 'fact',
                source TEXT NOT NULL DEFAULT 'explicit',
                speaker TEXT NOT NULL DEFAULT 'user',
                confidence REAL NOT NULL DEFAULT 0.9,
                scope TEXT NOT NULL DEFAULT 'global',
                scope_source TEXT NOT NULL DEFAULT 'operator',
                project_id TEXT,
                tags_json TEXT NOT NULL DEFAULT '[]',
                metadata_json TEXT NOT NULL DEFAULT '{}',
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS spear_memories_user_idx ON spear_memories (user_id, source, scope);
            CREATE INDEX IF NOT EXISTS spear_memories_project_idx ON spear_memories (user_id, project_id);
            "#,
        )?;
        Ok(Self {
            conn: Arc::new(Mutex::new(conn)),
            embedder: embedder.unwrap_or_else(|| Arc::new(DeterministicLocalEmbedder)),
            store_dir,
        })
    }

    pub fn store_dir(&self) -> &Path {
        &self.store_dir
    }

    pub async fn add_structured(
        &self,
        user_id: &str,
        content: &str,
        memory_type: &str,
        source: &str,
        speaker: &str,
        confidence: f64,
        scope: &str,
        scope_source: &str,
        project_id: Option<&str>,
        tags: &[String],
        metadata: &BTreeMap<String, Value>,
    ) -> Result<MemoryRecord, MemoryError> {
        if !matches!(scope, "global" | "project" | "task") {
            return Err(MemoryError::Validation(format!(
                "Invalid memory scope: {scope}"
            )));
        }
        let emb = self.embedder.embed(content).await?;
        if emb.len() != EMBEDDING_DIMS {
            return Err(MemoryError::Embedding(format!(
                "Expected {EMBEDDING_DIMS} dims, got {}",
                emb.len()
            )));
        }
        let id = format!("mem_{}", Uuid::new_v4().simple());
        let now = Utc::now().to_rfc3339();
        let tags_json = serde_json::to_string(tags)?;
        let metadata_json = serde_json::to_string(metadata)?;
        let blob = encode_f32_blob(&emb);

        {
            let conn = self.conn.lock().unwrap();
            conn.execute(
                r#"
                INSERT INTO spear_memories (
                    id, user_id, content, embedding, memory_type, source, speaker,
                    confidence, scope, scope_source, project_id, tags_json, metadata_json,
                    created_at, updated_at
                ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15)
                "#,
                params![
                    id,
                    user_id,
                    content,
                    blob,
                    memory_type,
                    source,
                    speaker,
                    confidence,
                    scope,
                    scope_source,
                    project_id,
                    tags_json,
                    metadata_json,
                    now,
                    now
                ],
            )?;
        }

        Ok(MemoryRecord {
            id,
            user_id: user_id.to_string(),
            content: content.to_string(),
            memory_type: memory_type.to_string(),
            source: source.to_string(),
            speaker: speaker.to_string(),
            confidence,
            scope: scope.to_string(),
            scope_source: scope_source.to_string(),
            project_id: project_id.map(str::to_string),
            tags: tags.to_vec(),
            metadata: metadata.clone(),
            created_at: now.clone(),
            updated_at: now,
        })
    }

    pub fn get_by_id(
        &self,
        user_id: &str,
        memory_id: &str,
    ) -> Result<Option<MemoryRecord>, MemoryError> {
        let conn = self.conn.lock().unwrap();
        Ok(conn
            .query_row(
                "SELECT id, user_id, content, memory_type, source, speaker, confidence, scope, scope_source, project_id, tags_json, metadata_json, created_at, updated_at FROM spear_memories WHERE id = ?1 AND user_id = ?2",
                params![memory_id, user_id],
                row_to_record,
            )
            .optional()?)
    }

    pub fn get_all(&self, user_id: &str, limit: usize) -> Result<Vec<MemoryRecord>, MemoryError> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare(
            "SELECT id, user_id, content, memory_type, source, speaker, confidence, scope, scope_source, project_id, tags_json, metadata_json, created_at, updated_at FROM spear_memories WHERE user_id = ?1 ORDER BY created_at DESC LIMIT ?2",
        )?;
        let rows = stmt.query_map(params![user_id, limit as i64], row_to_record)?;
        Ok(rows.collect::<Result<Vec<_>, _>>()?)
    }

    pub fn delete_by_id(&self, user_id: &str, memory_id: &str) -> Result<bool, MemoryError> {
        let conn = self.conn.lock().unwrap();
        let n = conn.execute(
            "DELETE FROM spear_memories WHERE id = ?1 AND user_id = ?2",
            params![memory_id, user_id],
        )?;
        Ok(n > 0)
    }

    pub fn delete_by_source(&self, user_id: &str, source: &str) -> Result<usize, MemoryError> {
        let conn = self.conn.lock().unwrap();
        let n = conn.execute(
            "DELETE FROM spear_memories WHERE user_id = ?1 AND source = ?2",
            params![user_id, source],
        )?;
        Ok(n)
    }

    pub fn delete_all_for_user(&self, user_id: &str) -> Result<usize, MemoryError> {
        let conn = self.conn.lock().unwrap();
        let n = conn.execute(
            "DELETE FROM spear_memories WHERE user_id = ?1",
            params![user_id],
        )?;
        Ok(n)
    }

    pub fn update_scope(
        &self,
        user_id: &str,
        memory_id: &str,
        scope: &str,
        scope_source: &str,
        project_id: Option<&str>,
    ) -> Result<bool, MemoryError> {
        if !matches!(scope, "global" | "project" | "task") {
            return Err(MemoryError::Validation(format!(
                "Invalid memory scope: {scope}"
            )));
        }
        let now = Utc::now().to_rfc3339();
        let conn = self.conn.lock().unwrap();
        let n = conn.execute(
            "UPDATE spear_memories SET scope = ?1, scope_source = ?2, project_id = ?3, updated_at = ?4 WHERE id = ?5 AND user_id = ?6",
            params![scope, scope_source, project_id, now, memory_id, user_id],
        )?;
        Ok(n > 0)
    }

    pub async fn search_scoped(
        &self,
        user_id: &str,
        query: &str,
        active_project_id: Option<&str>,
        limit: usize,
        floor: f64,
    ) -> Result<Vec<MemorySearchHit>, MemoryError> {
        let q_emb = self.embedder.embed(query).await?;
        let visible: BTreeSet<&str> = USER_VISIBLE_SOURCES.iter().copied().collect();
        let mut candidates = Vec::new();
        {
            let conn = self.conn.lock().unwrap();
            let mut stmt = conn.prepare(
                "SELECT id, user_id, content, memory_type, source, speaker, confidence, scope, scope_source, project_id, tags_json, metadata_json, created_at, updated_at, embedding FROM spear_memories WHERE user_id = ?1",
            )?;
            let mut rows = stmt.query(params![user_id])?;
            while let Some(row) = rows.next()? {
                let rec = row_to_record(row)?;
                if !visible.contains(rec.source.as_str()) {
                    continue;
                }
                // Quarantine legacy_default, invalid_default, task, and mismatched projects BEFORE floor/ranking
                if matches!(
                    rec.scope_source.as_str(),
                    "legacy_default" | "invalid_default"
                ) {
                    continue;
                }
                if rec.scope == "task" {
                    continue;
                }
                if rec.scope == "project" && rec.project_id.as_deref() != active_project_id {
                    continue;
                }
                let blob: Vec<u8> = row.get(14)?;
                let emb = decode_f32_blob(&blob);
                let raw_score = cosine_similarity(&q_emb, &emb);
                if raw_score < floor {
                    continue;
                }
                let sw = speaker_weight(&rec.speaker);
                let adjusted_score = raw_score * sw * rec.confidence;
                candidates.push(MemorySearchHit {
                    record: rec,
                    raw_score,
                    adjusted_score,
                });
            }
        }
        candidates.sort_by(|a, b| {
            b.adjusted_score
                .partial_cmp(&a.adjusted_score)
                .unwrap_or(std::cmp::Ordering::Equal)
        });
        candidates.truncate(limit.max(SEARCH_OVERFETCH).min(limit.max(1)));
        Ok(candidates)
    }

    pub fn stats(&self, user_id: &str) -> Result<MemoryStats, MemoryError> {
        let recs = self.get_all(user_id, 100_000)?;
        let mut by_source: BTreeMap<String, usize> = BTreeMap::new();
        let mut by_scope: BTreeMap<String, usize> = BTreeMap::new();
        let mut facts = 0usize;
        let mut episodes = 0usize;
        let mut conf_sum = 0.0f64;
        let mut conf_count = 0usize;

        for r in &recs {
            *by_source.entry(r.source.clone()).or_insert(0) += 1;
            *by_scope.entry(r.scope.clone()).or_insert(0) += 1;
            if r.source == "episode" || r.memory_type == "episode" {
                episodes += 1;
            } else if FACT_BUCKET_SOURCES.contains(&r.source.as_str()) {
                facts += 1;
                if r.source == "extracted" {
                    conf_sum += r.confidence;
                    conf_count += 1;
                }
            }
        }
        Ok(MemoryStats {
            total: recs.len(),
            facts,
            episodes,
            by_source,
            by_scope,
            avg_confidence: if conf_count > 0 {
                Some(conf_sum / conf_count as f64)
            } else {
                None
            },
        })
    }

    pub fn format_context(
        hits: &[MemorySearchHit],
        active_project_id: Option<&str>,
    ) -> Option<String> {
        if hits.is_empty() {
            return None;
        }
        let mut global_rows = Vec::new();
        let mut project_rows = Vec::new();
        for h in hits {
            let entry = serde_json::json!({
                "record_type": "memory",
                "id": h.record.id,
                "content": h.record.content,
                "scope": h.record.scope,
                "project_id": h.record.project_id,
                "memory_type": h.record.memory_type,
                "tags": h.record.tags,
                "score": (h.adjusted_score * 1000.0).round() / 1000.0,
            });
            if h.record.scope == "project" {
                project_rows.push(entry);
            } else {
                global_rows.push(entry);
            }
        }
        let mut records = Vec::new();
        if !project_rows.is_empty() {
            global_rows.truncate(SCOPED_GLOBAL_ROW_CAP_WHEN_PROJECT);
        }
        if !global_rows.is_empty() {
            records.push(serde_json::json!({"record_type": "memory_section", "section": "global"}));
            records.extend(global_rows);
        }
        if !project_rows.is_empty() {
            records.push(serde_json::json!({
                "record_type": "memory_section",
                "section": "project",
                "project_id": active_project_id,
            }));
            records.extend(project_rows);
        }
        render_untrusted_json_block("MEMORY DATA", &records).ok()
    }
}

fn row_to_record(row: &rusqlite::Row<'_>) -> rusqlite::Result<MemoryRecord> {
    let tags_s: String = row.get(10)?;
    let meta_s: String = row.get(11)?;
    let tags: Vec<String> = serde_json::from_str(&tags_s).unwrap_or_default();
    let metadata: BTreeMap<String, Value> = serde_json::from_str(&meta_s).unwrap_or_default();
    Ok(MemoryRecord {
        id: row.get(0)?,
        user_id: row.get(1)?,
        content: row.get(2)?,
        memory_type: row.get(3)?,
        source: row.get(4)?,
        speaker: row.get(5)?,
        confidence: row.get(6)?,
        scope: row.get(7)?,
        scope_source: row.get(8)?,
        project_id: row.get(9)?,
        tags,
        metadata,
        created_at: row.get(12)?,
        updated_at: row.get(13)?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[tokio::test]
    async fn scoped_search_quarantines_other_projects_and_formats_envelope() {
        let dir = TempDir::new().unwrap();
        let store = MemoryStore::open(dir.path(), None).unwrap();

        let _ = store
            .add_structured(
                "u1",
                "Alice prefers oat milk in coffee",
                "fact",
                "extracted",
                "user",
                0.95,
                "global",
                "classifier",
                None,
                &["coffee".into()],
                &BTreeMap::new(),
            )
            .await
            .unwrap();
        let _ = store
            .add_structured(
                "u1",
                "Project Alpha uses Rust 2024 edition",
                "fact",
                "extracted",
                "user",
                0.95,
                "project",
                "operator",
                Some("alpha"),
                &["rust".into()],
                &BTreeMap::new(),
            )
            .await
            .unwrap();
        let _ = store
            .add_structured(
                "u1",
                "Project Beta uses Python 3.13",
                "fact",
                "extracted",
                "user",
                0.95,
                "project",
                "operator",
                Some("beta"),
                &["python".into()],
                &BTreeMap::new(),
            )
            .await
            .unwrap();

        let hits = store
            .search_scoped("u1", "Rust coffee", Some("alpha"), 10, 0.05)
            .await
            .unwrap();
        assert!(
            hits.iter()
                .all(|h| h.record.project_id.as_deref() != Some("beta"))
        );
        assert!(
            hits.iter()
                .any(|h| h.record.project_id.as_deref() == Some("alpha"))
        );

        let block = MemoryStore::format_context(&hits, Some("alpha")).unwrap();
        assert!(block.contains("MEMORY DATA"));
        assert!(block.contains("oat milk"));
    }
}
