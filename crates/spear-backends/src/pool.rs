//! Per-lane subprocess pool with idle eviction, max session age recycling, and force-kill.

use crate::acp::{AcpBackend, AcpFlavor};
use crate::backend::{AgentBackend, AgentRuntimeIdentity, BackendError, PromptInput, StreamEvent};
use crate::claude::ClaudeCodeBackend;
use crate::codex::CodexBackend;
use crate::pi::PiBackend;
use spear_core::config::{Config, WorkspaceConfig};
use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::{Mutex, mpsc};

pub const EVICTION_CHECK_INTERVAL: Duration = Duration::from_secs(60);

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum RuntimePoolKey {
    LegacyChat(i64),
    Profile(String),
    CanonicalLane {
        channel_id: String,
        agent_id: String,
        runtime_profile_id: String,
    },
    Routed {
        base: Box<RuntimePoolKey>,
        backend_option_id: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BackendSelection {
    pub backend: String,
    pub provider: String,
    pub model: String,
    pub workspace: PathBuf,
    pub timeout_seconds: u64,
    pub workspace_config: Option<WorkspaceConfig>,
    pub retained_context_revision: Option<String>,
}

struct PooledEntry {
    backend: Arc<Mutex<Box<dyn AgentBackend>>>,
    selection: BackendSelection,
    last_used: Instant,
}

#[derive(Clone)]
pub struct SubprocessPool {
    config: Config,
    entries: Arc<Mutex<HashMap<RuntimePoolKey, PooledEntry>>>,
    in_flight: Arc<Mutex<HashSet<RuntimePoolKey>>>,
    pending_invalidations: Arc<Mutex<HashSet<RuntimePoolKey>>>,
}

impl SubprocessPool {
    pub fn new(config: Config) -> Self {
        Self {
            config,
            entries: Arc::new(Mutex::new(HashMap::new())),
            in_flight: Arc::new(Mutex::new(HashSet::new())),
            pending_invalidations: Arc::new(Mutex::new(HashSet::new())),
        }
    }

    fn instantiate_backend(
        &self,
        sel: &BackendSelection,
    ) -> Result<Box<dyn AgentBackend>, BackendError> {
        let data_dir = self.config.data_dir.clone();
        match sel.backend.as_str() {
            "claude" => Ok(Box::new(ClaudeCodeBackend::new(
                &sel.model,
                sel.workspace.clone(),
                sel.timeout_seconds,
                self.config.turn_deadline_seconds,
                &self.config.claude_effort_level,
                self.config.claude_autocompact_pct,
                sel.workspace_config.clone(),
                data_dir,
            ))),
            "codex" => Ok(Box::new(CodexBackend::new(
                &sel.model,
                sel.workspace.clone(),
                sel.timeout_seconds,
                self.config.codex_turn_deadline_seconds,
                &self.config.codex_effort_level,
                sel.workspace_config.clone(),
                data_dir,
            ))),
            "goose" => Ok(Box::new(AcpBackend::new(
                AcpFlavor::Goose,
                &sel.model,
                &sel.provider,
                sel.workspace.clone(),
                sel.timeout_seconds,
                self.config.turn_deadline_seconds,
                sel.workspace_config.clone(),
                data_dir,
            ))),
            "opencode" => Ok(Box::new(AcpBackend::new(
                AcpFlavor::OpenCode,
                &sel.model,
                &sel.provider,
                sel.workspace.clone(),
                sel.timeout_seconds,
                self.config.turn_deadline_seconds,
                sel.workspace_config.clone(),
                data_dir,
            ))),
            "pi" => Ok(Box::new(PiBackend::new(
                &sel.model,
                &sel.provider,
                sel.workspace.clone(),
                sel.timeout_seconds,
                self.config.turn_deadline_seconds,
                sel.workspace_config.clone(),
                data_dir,
            ))),
            other => Err(BackendError(format!("Unsupported backend: {other}"))),
        }
    }

    fn needs_recycle(&self, entry: &PooledEntry, desired: &BackendSelection) -> bool {
        entry.selection != *desired
    }

    pub async fn get_or_spawn(
        &self,
        key: &RuntimePoolKey,
        selection: &BackendSelection,
    ) -> Result<Arc<Mutex<Box<dyn AgentBackend>>>, BackendError> {
        let old_backend = {
            let mut map = self.entries.lock().await;
            if let Some(existing) = map.get_mut(key) {
                let age_expired = if self.config.agent_max_session_hours > 0.0 {
                    let b = existing.backend.lock().await;
                    b.session_started_at().is_some_and(|started| {
                        started.elapsed().as_secs_f64()
                            >= self.config.agent_max_session_hours * 3600.0
                    })
                } else {
                    false
                };
                if !age_expired && !self.needs_recycle(existing, selection) {
                    existing.last_used = Instant::now();
                    return Ok(Arc::clone(&existing.backend));
                }
                map.remove(key).map(|e| e.backend)
            } else {
                None
            }
        };

        if let Some(old) = old_backend {
            let mut b = old.lock().await;
            let _ = b.shutdown().await;
        }

        let created = Arc::new(Mutex::new(self.instantiate_backend(selection)?));
        let mut map = self.entries.lock().await;
        map.insert(
            key.clone(),
            PooledEntry {
                backend: Arc::clone(&created),
                selection: selection.clone(),
                last_used: Instant::now(),
            },
        );
        Ok(created)
    }

    pub async fn send(
        &self,
        key: &RuntimePoolKey,
        selection: &BackendSelection,
        prompt: PromptInput,
        identity: Option<&AgentRuntimeIdentity>,
        tx: mpsc::Sender<StreamEvent>,
    ) -> Result<(), BackendError> {
        {
            self.in_flight.lock().await.insert(key.clone());
        }
        let backend_arc = self.get_or_spawn(key, selection).await?;
        let send_res = {
            let mut guard = backend_arc.lock().await;
            guard.send(prompt, identity, tx).await
        };
        {
            self.in_flight.lock().await.remove(key);
        }
        let should_invalidate = self.pending_invalidations.lock().await.remove(key);
        if should_invalidate {
            self.reset_lane(key).await;
        } else if let Some(entry) = self.entries.lock().await.get_mut(key) {
            entry.last_used = Instant::now();
        }
        send_res
    }

    pub async fn invalidate_retained_context(&self, key: &RuntimePoolKey) {
        if self.in_flight.lock().await.contains(key) {
            self.pending_invalidations.lock().await.insert(key.clone());
            return;
        }
        self.reset_lane(key).await;
    }

    pub async fn reset_lane(&self, key: &RuntimePoolKey) {
        let removed = self.entries.lock().await.remove(key);
        if let Some(entry) = removed {
            let mut b = entry.backend.lock().await;
            let _ = b.shutdown().await;
        }
    }

    pub async fn force_kill_lane(&self, key: &RuntimePoolKey) {
        let removed = self.entries.lock().await.remove(key);
        if let Some(entry) = removed {
            let mut b = entry.backend.lock().await;
            b.force_kill();
        }
    }

    pub async fn evict_idle(&self) -> usize {
        if self.config.agent_idle_timeout == 0 {
            return 0;
        }
        let ttl = Duration::from_secs(self.config.agent_idle_timeout);
        let in_flight = self.in_flight.lock().await.clone();
        let to_evict: Vec<Arc<Mutex<Box<dyn AgentBackend>>>> = {
            let mut map = self.entries.lock().await;
            let expired_keys: Vec<RuntimePoolKey> = map
                .iter()
                .filter(|(k, v)| !in_flight.contains(*k) && v.last_used.elapsed() > ttl)
                .map(|(k, _)| k.clone())
                .collect();
            expired_keys
                .into_iter()
                .filter_map(|k| map.remove(&k).map(|e| e.backend))
                .collect()
        };
        let count = to_evict.len();
        for b in to_evict {
            let mut guard = b.lock().await;
            let _ = guard.shutdown().await;
        }
        count
    }

    pub async fn shutdown_all(&self) {
        let all: Vec<Arc<Mutex<Box<dyn AgentBackend>>>> = {
            let mut map = self.entries.lock().await;
            map.drain().map(|(_, e)| e.backend).collect()
        };
        for b in all {
            let mut guard = b.lock().await;
            let _ = guard.shutdown().await;
        }
    }

    pub async fn active_lane_count(&self) -> usize {
        self.entries.lock().await.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[tokio::test]
    async fn pool_spawns_and_resets_lanes() {
        let dir = TempDir::new().unwrap();
        let cfg = Config::default_for_tests(dir.path());
        let pool = SubprocessPool::new(cfg);
        let key = RuntimePoolKey::LegacyChat(1);
        let sel = BackendSelection {
            backend: "claude".into(),
            provider: "anthropic".into(),
            model: "sonnet".into(),
            workspace: dir.path().to_path_buf(),
            timeout_seconds: 30,
            workspace_config: None,
            retained_context_revision: None,
        };
        let _ = pool.get_or_spawn(&key, &sel).await.unwrap();
        assert_eq!(pool.active_lane_count().await, 1);
        pool.reset_lane(&key).await;
        assert_eq!(pool.active_lane_count().await, 0);
    }
}
