//! Candidate consolidation retrieval (multi-query semantic + lexical rescue + reciprocal rank).

use crate::vector_store::{MemoryError, MemoryRecord, MemoryStore};
use std::collections::{BTreeMap, BTreeSet};

pub const MAX_SEMANTIC_QUERIES: usize = 4;
pub const MAX_SEMANTIC_QUERY_CHARS: usize = 800;
pub const MAX_CLAIM_CHARS: usize = 400;
pub const LEXICAL_SCAN_LIMIT: usize = 1000;

#[derive(Debug, Clone)]
pub struct ConsolidationCandidate {
    pub record: MemoryRecord,
    pub score: f64,
}

fn cap_chars(text: &str, max: usize) -> String {
    text.chars().take(max).collect()
}

pub fn build_consolidation_queries(user_text: &str, assistant_text: &str) -> Vec<(String, f64)> {
    let mut queries = Vec::new();
    let u_trimmed = user_text.trim();
    let a_trimmed = assistant_text.trim();
    if !u_trimmed.is_empty() {
        queries.push((cap_chars(u_trimmed, MAX_CLAIM_CHARS), 1.4));
        let combined = format!("{u_trimmed}\n{a_trimmed}");
        queries.push((cap_chars(&combined, MAX_SEMANTIC_QUERY_CHARS), 1.2));
    }
    if !a_trimmed.is_empty() {
        queries.push((cap_chars(a_trimmed, MAX_CLAIM_CHARS), 1.0));
        let combined = format!("{a_trimmed}\n{u_trimmed}");
        queries.push((cap_chars(&combined, MAX_SEMANTIC_QUERY_CHARS), 0.8));
    }
    queries.truncate(MAX_SEMANTIC_QUERIES);
    queries
}

fn token_set(text: &str) -> BTreeSet<String> {
    text.to_lowercase()
        .split(|c: char| !c.is_alphanumeric())
        .filter(|s| s.len() >= 3)
        .map(str::to_string)
        .collect()
}

pub async fn retrieve_consolidation_candidates(
    store: &MemoryStore,
    user_id: &str,
    user_text: &str,
    assistant_text: &str,
    active_project_id: Option<&str>,
    limit: usize,
) -> Result<Vec<ConsolidationCandidate>, MemoryError> {
    if limit == 0 {
        return Ok(Vec::new());
    }
    let queries = build_consolidation_queries(user_text, assistant_text);
    let fetch_limit = (limit * 2).clamp(8, 32);

    let mut by_id: BTreeMap<String, (MemoryRecord, f64, f64)> = BTreeMap::new();
    for (q_idx, (query, weight)) in queries.iter().enumerate() {
        let hits = store
            .search_scoped(user_id, query, active_project_id, fetch_limit, 0.15)
            .await?;
        for (rank, hit) in hits.into_iter().enumerate() {
            if hit.record.source == "episode" || hit.record.memory_type == "episode" {
                continue;
            }
            let rrf = 1.0 / (60.0 + (rank as f64) + (q_idx as f64));
            let sem = hit.raw_score * weight;
            by_id
                .entry(hit.record.id.clone())
                .and_modify(|(_, best_sem, rr)| {
                    if sem > *best_sem {
                        *best_sem = sem;
                    }
                    *rr += rrf;
                })
                .or_insert((hit.record, sem, rrf));
        }
    }

    // Bounded lexical rescue scan
    let query_tokens = token_set(&format!("{user_text} {assistant_text}"));
    if !query_tokens.is_empty() {
        let all = store.get_all(user_id, LEXICAL_SCAN_LIMIT)?;
        for rec in all {
            if rec.source == "episode" || rec.memory_type == "episode" {
                continue;
            }
            if matches!(
                rec.scope_source.as_str(),
                "legacy_default" | "invalid_default"
            ) || rec.scope == "task"
                || (rec.scope == "project" && rec.project_id.as_deref() != active_project_id)
            {
                continue;
            }
            let rec_tokens = token_set(&rec.content);
            let overlap = query_tokens.intersection(&rec_tokens).count();
            if overlap == 0 {
                continue;
            }
            let lex_score = (overlap as f64) / (query_tokens.len().max(1) as f64);
            if lex_score >= 0.25 {
                let entry = by_id.entry(rec.id.clone()).or_insert((rec, 0.0, 0.0));
                entry.1 += lex_score * 2.0;
            }
        }
    }

    let mut ranked: Vec<ConsolidationCandidate> = by_id
        .into_values()
        .map(|(record, sem, rr)| ConsolidationCandidate {
            record,
            score: sem + rr,
        })
        .collect();
    ranked.sort_by(|a, b| {
        b.score
            .partial_cmp(&a.score)
            .unwrap_or(std::cmp::Ordering::Equal)
    });
    ranked.truncate(limit);
    Ok(ranked)
}
