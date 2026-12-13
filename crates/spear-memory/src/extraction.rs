//! Two-stage semantic memory extraction (Stage 1: facts + episode classifier; Stage 2: episodes).

use crate::consolidation::retrieve_consolidation_candidates;
use crate::vector_store::{MemoryError, MemoryStore};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use spear_backends::oneshot::{OneShotRequest, build_reasoner};
use spear_core::config::{Config, MemoryProjectConfig, ModelRole, get_model_for};
use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

pub const MAX_USER_CHARS: usize = 2000;
pub const MAX_ASSISTANT_CHARS: usize = 500;
pub const PRIOR_USER_CHARS: usize = 800;
pub const PRIOR_ASSISTANT_CHARS: usize = 1200;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExtractedFact {
    pub content: String,
    pub tags: Vec<String>,
    pub confidence: f64,
    pub confirmation_quote: Option<String>,
    pub intent: String,
    pub existing_id: Option<String>,
    pub speaker: String,
    pub scope_hint: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExtractionResult {
    pub facts_written: usize,
    pub facts_updated: usize,
    pub facts_skipped: usize,
    pub episode_written: bool,
}

fn cap_chars(s: &str, max: usize) -> String {
    s.chars().take(max).collect()
}

pub fn build_extraction_payload(
    user_text: &str,
    assistant_text: &str,
    prior_pairs: &[(String, String)],
    candidates: &[crate::consolidation::ConsolidationCandidate],
) -> String {
    let mut parts = Vec::new();
    if !prior_pairs.is_empty() {
        parts.push("[PRIOR CONTEXT]".to_string());
        for (u, a) in prior_pairs {
            parts.push(format!("User: {}", cap_chars(u, PRIOR_USER_CHARS)));
            parts.push(format!(
                "Assistant: {}",
                cap_chars(a, PRIOR_ASSISTANT_CHARS)
            ));
        }
    }
    if !candidates.is_empty() {
        parts.push("[EXISTING CANDIDATE FACTS]".to_string());
        for c in candidates {
            parts.push(format!("- id={} content={}", c.record.id, c.record.content));
        }
    }
    parts.push(format!(
        "[CURRENT EXCHANGE]\nUser: {}\nAssistant: {}",
        cap_chars(user_text, MAX_USER_CHARS),
        cap_chars(assistant_text, MAX_ASSISTANT_CHARS)
    ));
    parts.join("\n")
}

pub fn validate_facts(
    raw_facts: Vec<ExtractedFact>,
    candidate_ids: &BTreeSet<String>,
    assistant_window: &str,
) -> Vec<ExtractedFact> {
    let mut seen_existing = BTreeSet::new();
    let mut valid = Vec::new();
    for mut fact in raw_facts.into_iter().take(5) {
        let content = fact.content.trim().to_string();
        if content.is_empty() {
            continue;
        }
        if !matches!(fact.intent.as_str(), "new" | "update_of" | "skip_redundant") {
            continue;
        }
        if fact.intent == "new" && fact.existing_id.is_some() {
            fact.existing_id = None;
        }
        if matches!(fact.intent.as_str(), "update_of" | "skip_redundant") {
            let Some(ref eid) = fact.existing_id else {
                continue;
            };
            if !candidate_ids.contains(eid) || !seen_existing.insert(eid.clone()) {
                continue;
            }
        }
        if let Some(ref quote) = fact.confirmation_quote {
            if quote.chars().count() < 20 {
                continue;
            }
            if assistant_window.contains(quote.as_str()) {
                fact.speaker = "assistant".into();
            }
        }
        fact.content = content;
        fact.tags.truncate(5);
        fact.confidence = fact.confidence.clamp(0.5, 1.0);
        if !matches!(fact.speaker.as_str(), "user" | "assistant") {
            fact.speaker = "user".into();
        }
        valid.push(fact);
    }
    valid
}

pub fn route_write_scope(
    scope_hint: Option<&str>,
    active_project: Option<&MemoryProjectConfig>,
) -> (String, String, Option<String>, f64) {
    let Some(proj) = active_project.filter(|p| p.memory_enabled) else {
        return ("global".into(), "extraction_default".into(), None, 0.6);
    };
    if let Some(hint) = scope_hint {
        if hint == "project" {
            return (
                "project".into(),
                "classifier".into(),
                Some(proj.project_id.clone()),
                0.9,
            );
        }
        if hint == "global" {
            return ("global".into(), "classifier".into(), None, 0.9);
        }
    }
    let default_scope = if proj.default_scope_for_new_facts == "global" {
        "global"
    } else {
        "project"
    };
    let pid = if default_scope == "project" {
        Some(proj.project_id.clone())
    } else {
        None
    };
    (default_scope.into(), "extraction_default".into(), pid, 0.6)
}

pub async fn extract_and_store(
    store: &MemoryStore,
    config: &Config,
    user_id: &str,
    user_text: &str,
    assistant_text: &str,
    prior_pairs: &[(String, String)],
    active_project: Option<&MemoryProjectConfig>,
    backend: &str,
    provider: &str,
    os_user: Option<&str>,
    provenance: &BTreeMap<String, Value>,
) -> Result<ExtractionResult, MemoryError> {
    if !config.memory_enabled || !config.memory_extraction_enabled {
        return Ok(ExtractionResult {
            facts_written: 0,
            facts_updated: 0,
            facts_skipped: 0,
            episode_written: false,
        });
    }

    let project_id = active_project
        .filter(|p| p.memory_enabled)
        .map(|p| p.project_id.as_str());
    let candidates = retrieve_consolidation_candidates(
        store,
        user_id,
        user_text,
        assistant_text,
        project_id,
        config.memory_consolidation_candidates_n,
    )
    .await?;
    let candidate_ids: BTreeSet<String> = candidates.iter().map(|c| c.record.id.clone()).collect();
    let payload = build_extraction_payload(user_text, assistant_text, prior_pairs, &candidates);

    let reasoner =
        build_reasoner(backend, provider).map_err(|e| MemoryError::Validation(e.to_string()))?;
    let ext_model = get_model_for(ModelRole::MemoryExtraction, backend, provider, "")
        .map_err(|e| MemoryError::Validation(e.to_string()))?;

    let schema = serde_json::json!({
        "type": "object",
        "properties": {
            "facts": {
                "type": "array",
                "items": {
                    "type": "object",
                    "properties": {
                        "content": {"type": "string"},
                        "tags": {"type": "array", "items": {"type": "string"}},
                        "confidence": {"type": "number"},
                        "confirmation_quote": {"type": "string"},
                        "intent": {"type": "string"},
                        "existing_id": {"type": "string"},
                        "speaker": {"type": "string"},
                        "scope_hint": {"type": "string"}
                    },
                    "required": ["content", "tags", "confidence", "intent", "speaker"]
                }
            },
            "has_episode": {"type": "boolean"}
        },
        "required": ["facts", "has_episode"]
    });

    let resp = reasoner
        .run(OneShotRequest {
            prompt: payload,
            system_prompt: Some(
                "Extract durable user/project facts (max 5) and classify has_episode=true when a meaningful multi-step task or decision occurred.".into(),
            ),
            model: Some(ext_model),
            json_schema: Some(schema),
            timeout: Duration::from_secs(config.memory_extraction_timeout_s),
            os_user: os_user.map(str::to_string),
        })
        .await
        .map_err(|e| MemoryError::Validation(e.to_string()))?;

    let parsed = resp.structured_output.unwrap_or(Value::Null);
    let raw_facts: Vec<ExtractedFact> = parsed
        .get("facts")
        .cloned()
        .and_then(|v| serde_json::from_value(v).ok())
        .unwrap_or_default();
    let has_episode = parsed
        .get("has_episode")
        .and_then(Value::as_bool)
        .unwrap_or(false);

    let valid = validate_facts(
        raw_facts,
        &candidate_ids,
        &cap_chars(assistant_text, MAX_ASSISTANT_CHARS),
    );
    let mut facts_written = 0usize;
    let mut facts_updated = 0usize;
    let mut facts_skipped = 0usize;

    for fact in valid {
        if fact.intent == "skip_redundant" {
            facts_skipped += 1;
            continue;
        }
        let (scope, scope_source, pid, _scope_conf) =
            route_write_scope(fact.scope_hint.as_deref(), active_project);
        if fact.intent == "update_of"
            && let Some(ref eid) = fact.existing_id
        {
            let _ = store.delete_by_id(user_id, eid)?;
            let _ = store
                .add_structured(
                    user_id,
                    &fact.content,
                    "fact",
                    "extracted",
                    &fact.speaker,
                    fact.confidence,
                    &scope,
                    &scope_source,
                    pid.as_deref(),
                    &fact.tags,
                    provenance,
                )
                .await?;
            facts_updated += 1;
            continue;
        }
        // Paraphrase dedup check
        let dup = store
            .search_scoped(
                user_id,
                &fact.content,
                pid.as_deref(),
                5,
                config.memory_duplicate_threshold,
            )
            .await?;
        if !dup.is_empty() {
            facts_skipped += 1;
            continue;
        }
        let _ = store
            .add_structured(
                user_id,
                &fact.content,
                "fact",
                "extracted",
                &fact.speaker,
                fact.confidence,
                &scope,
                &scope_source,
                pid.as_deref(),
                &fact.tags,
                provenance,
            )
            .await?;
        facts_written += 1;
    }

    let mut episode_written = false;
    if has_episode
        && let Ok(ep_model) = get_model_for(ModelRole::MemoryEpisode, backend, provider, "")
    {
        let ep_resp = reasoner
                .run(OneShotRequest {
                    prompt: format!("User: {user_text}\nAssistant: {assistant_text}"),
                    system_prompt: Some("Summarize this completed episode into JSON {goal, approach, outcome, outcome_quality, tags}.".into()),
                    model: Some(ep_model),
                    json_schema: None,
                    timeout: Duration::from_secs(config.memory_episode_timeout_s),
                    os_user: os_user.map(str::to_string),
                })
                .await;
        if let Ok(ep) = ep_resp {
            let (scope, scope_source, pid, _) = route_write_scope(None, active_project);
            let _ = store
                .add_structured(
                    user_id,
                    ep.text.trim(),
                    "episode",
                    "episode",
                    "episode_summary",
                    1.0,
                    &scope,
                    &scope_source,
                    pid.as_deref(),
                    &[],
                    provenance,
                )
                .await;
            episode_written = true;
        }
    }

    Ok(ExtractionResult {
        facts_written,
        facts_updated,
        facts_skipped,
        episode_written,
    })
}
