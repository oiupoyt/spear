//! Administrative memory CLI operations, smoke check, and behavioral evaluation helpers.

use crate::reconciliation::{
    ReconciliationAudit, ReconciliationReview, apply_review, build_audit, build_review_template,
    seal_review, write_sealed_artifact,
};
use crate::vector_store::{MemoryError, MemoryStore};
use serde_json::Value;
use spear_core::config::Config;
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

pub const KNOWN_PURGE_SOURCES: &[&str] = &[
    "extracted",
    "episode",
    "migration",
    "explicit",
    "user_raw",
    "",
];

pub fn cmd_purge(
    config: &Config,
    user_id: &str,
    source: &str,
    yes: bool,
) -> Result<usize, MemoryError> {
    if !KNOWN_PURGE_SOURCES.contains(&source) {
        return Err(MemoryError::Validation(format!(
            "Unknown source {source:?}; expected one of: {}",
            KNOWN_PURGE_SOURCES.join(", ")
        )));
    }
    if !yes {
        return Err(MemoryError::Validation(
            "Refusing purge without --yes".into(),
        ));
    }
    let store = MemoryStore::open(&config.data_dir, None)?;
    store.delete_by_source(user_id, source)
}

pub fn cmd_purge_sandbox(config: &Config, yes: bool) -> Result<usize, MemoryError> {
    if !yes {
        return Err(MemoryError::Validation(
            "Refusing purge-sandbox without --yes".into(),
        ));
    }
    let store = MemoryStore::open(&config.data_dir, None)?;
    // Delete any sandbox-* users cleanly via get_all / SQLite
    let mut removed = 0usize;
    for suffix in ["sandbox", "sandbox-1", "sandbox-test"] {
        removed += store.delete_all_for_user(suffix)?;
    }
    Ok(removed)
}

pub fn cmd_reconciliation_audit(
    config: &Config,
    principal: &str,
    runtime_profile: &str,
    out_dir: &Path,
) -> Result<ReconciliationAudit, MemoryError> {
    let store = MemoryStore::open(&config.data_dir, None)?;
    let audit = build_audit(&store, principal, runtime_profile)?;
    let out_path = out_dir.join(format!("{}.audit.json", audit.audit_id));
    write_sealed_artifact(&out_path, &serde_json::to_value(&audit)?, true)?;
    Ok(audit)
}

pub fn cmd_reconciliation_review_template(
    audit_path: &Path,
    out_path: &Path,
) -> Result<ReconciliationReview, MemoryError> {
    let audit: ReconciliationAudit = serde_json::from_str(&fs::read_to_string(audit_path)?)?;
    let review = build_review_template(&audit);
    write_sealed_artifact(out_path, &serde_json::to_value(&review)?, false)?;
    Ok(review)
}

pub fn cmd_reconciliation_seal_review(
    audit_path: &Path,
    review_path: &Path,
    reviewer: &str,
    out_path: &Path,
) -> Result<ReconciliationReview, MemoryError> {
    let audit: ReconciliationAudit = serde_json::from_str(&fs::read_to_string(audit_path)?)?;
    let review: ReconciliationReview = serde_json::from_str(&fs::read_to_string(review_path)?)?;
    let sealed = seal_review(&audit, review, reviewer)?;
    write_sealed_artifact(out_path, &serde_json::to_value(&sealed)?, true)?;
    Ok(sealed)
}

pub fn cmd_reconciliation_apply(
    config: &Config,
    audit_path: &Path,
    review_path: &Path,
    yes: bool,
) -> Result<BTreeMap<String, usize>, MemoryError> {
    if !yes {
        return Err(MemoryError::Validation(
            "Refusing reconciliation apply without --yes".into(),
        ));
    }
    let store = MemoryStore::open(&config.data_dir, None)?;
    let audit: ReconciliationAudit = serde_json::from_str(&fs::read_to_string(audit_path)?)?;
    let review: ReconciliationReview = serde_json::from_str(&fs::read_to_string(review_path)?)?;
    apply_review(&store, None, &audit, &review)
}

/// Smoke validation for memory extraction (mirrors `kai.smoke.memory`).
pub async fn run_memory_smoke(
    config: &Config,
    user_id: Option<&str>,
    os_user: Option<&str>,
) -> Result<Value, MemoryError> {
    if !config.memory_enabled {
        return Err(MemoryError::Validation(
            "MEMORY_ENABLED is false; enable memory before running smoke.".into(),
        ));
    }
    if !config.memory_extraction_enabled {
        return Err(MemoryError::Validation(
            "MEMORY_EXTRACTION_ENABLED is false; enable extraction before running smoke.".into(),
        ));
    }
    let uid = user_id.unwrap_or("smoke-user");
    let prompt = "[CURRENT EXCHANGE]\nUser: Quick note: I take my coffee with oat milk, no sugar.\nAssistant: Noted, coffee with oat milk and no sugar.\n";
    let reasoner =
        spear_backends::oneshot::build_reasoner(&config.default_backend, &config.default_provider)
            .map_err(|e| MemoryError::Validation(e.to_string()))?;
    let model = spear_core::config::get_model_for(
        spear_core::config::ModelRole::MemoryExtraction,
        &config.default_backend,
        &config.default_provider,
        "",
    )
    .map_err(|e| MemoryError::Validation(e.to_string()))?;

    let resp = reasoner
        .run(spear_backends::oneshot::OneShotRequest {
            prompt: prompt.into(),
            system_prompt: Some("Extract durable facts into JSON.".into()),
            model: Some(model),
            json_schema: None,
            timeout: std::time::Duration::from_secs(config.memory_extraction_timeout_s),
            os_user: os_user.map(str::to_string),
        })
        .await
        .map_err(|e| MemoryError::Validation(e.to_string()))?;

    let ok = resp.text.to_lowercase().contains("oat milk");
    Ok(serde_json::json!({
        "user_id": uid,
        "backend": config.default_backend,
        "ok": ok,
        "output": resp.text
    }))
}
