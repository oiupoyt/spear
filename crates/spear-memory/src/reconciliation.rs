//! 4-step SHA-256 sealed memory reconciliation workflow (`audit -> review -> seal -> apply`).

use crate::vector_store::{MemoryError, MemoryRecord, MemoryStore};
use chrono::Utc;
use rusqlite::Connection;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use spear_core::domain::encode_canonical_json_object;
use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use uuid::Uuid;

pub const FORMAT_VERSION: u32 = 1;
pub const DECISIONS: &[&str] = &["pending", "approve", "reject", "defer"];
pub const APPLICABLE_ACTIONS: &[&str] = &[
    "adopt_as_current",
    "adopt_corrected",
    "keep_first_retract_rest",
    "expire_all",
    "record_episode_chain",
];

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditCandidate {
    pub candidate_id: String,
    pub category: String,
    pub recommended_action: String,
    pub memory_ids: Vec<String>,
    pub summary: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReconciliationAudit {
    pub format_version: u32,
    pub doc_type: String,
    pub audit_id: String,
    pub principal_id: String,
    pub runtime_profile_id: String,
    pub created_at: String,
    pub candidates: Vec<AuditCandidate>,
    pub sha256: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReviewDecisionEntry {
    pub candidate_id: String,
    pub decision: String,
    pub action: String,
    pub note: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReconciliationReview {
    pub format_version: u32,
    pub doc_type: String,
    pub audit_id: String,
    pub audit_sha256: String,
    pub reviewer: Option<String>,
    pub sealed_at: Option<String>,
    pub decisions: Vec<ReviewDecisionEntry>,
    pub sha256: Option<String>,
}

pub fn document_digest(val: &serde_json::Value) -> Result<String, MemoryError> {
    let mut cloned = val.clone();
    if let Some(obj) = cloned.as_object_mut() {
        obj.remove("sha256");
    }
    let (_, canonical) = encode_canonical_json_object(&cloned, "document")
        .map_err(|e| MemoryError::Validation(e.to_string()))?;
    let mut h = Sha256::new();
    h.update(canonical.as_bytes());
    Ok(hex::encode(h.finalize()))
}

pub fn build_audit(
    store: &MemoryStore,
    principal_id: &str,
    runtime_profile_id: &str,
) -> Result<ReconciliationAudit, MemoryError> {
    let records = store.get_all(principal_id, 50_000)?;
    let mut by_norm: HashMap<String, Vec<MemoryRecord>> = HashMap::new();
    let mut candidates = Vec::new();
    let now = Utc::now();

    for r in records {
        let norm = r
            .content
            .to_lowercase()
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ");
        by_norm.entry(norm).or_default().push(r.clone());

        if let Ok(ts) = chrono::DateTime::parse_from_rfc3339(&r.created_at)
            && (now - ts.with_timezone(&Utc)).num_days() >= 180
            && (r.content.to_lowercase().contains("currently")
                || r.content.to_lowercase().contains("today"))
        {
            candidates.push(AuditCandidate {
                candidate_id: format!("cand_{}", Uuid::new_v4().simple()),
                category: "stale_current_state".into(),
                recommended_action: "expire_all".into(),
                memory_ids: vec![r.id],
                summary: format!("Stale time-sensitive claim: {}", r.content),
            });
        }
    }

    for (_norm, group) in by_norm {
        if group.len() > 1 {
            candidates.push(AuditCandidate {
                candidate_id: format!("cand_{}", Uuid::new_v4().simple()),
                category: "likely_duplicate".into(),
                recommended_action: "keep_first_retract_rest".into(),
                memory_ids: group.iter().map(|g| g.id.clone()).collect(),
                summary: format!("{} identical/near-identical rows", group.len()),
            });
        }
    }

    let mut audit = ReconciliationAudit {
        format_version: FORMAT_VERSION,
        doc_type: "spear.memory_reconciliation.audit".into(),
        audit_id: format!("aud_{}", Uuid::new_v4().simple()),
        principal_id: principal_id.to_string(),
        runtime_profile_id: runtime_profile_id.to_string(),
        created_at: now.to_rfc3339(),
        candidates,
        sha256: String::new(),
    };
    let val = serde_json::to_value(&audit)?;
    audit.sha256 = document_digest(&val)?;
    Ok(audit)
}

pub fn write_sealed_artifact(
    path: &Path,
    val: &serde_json::Value,
    readonly: bool,
) -> Result<(), MemoryError> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
        let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o700));
    }
    fs::write(path, serde_json::to_string_pretty(val)?)?;
    let mode = if readonly { 0o400 } else { 0o600 };
    fs::set_permissions(path, fs::Permissions::from_mode(mode))?;
    Ok(())
}

pub fn build_review_template(audit: &ReconciliationAudit) -> ReconciliationReview {
    let decisions = audit
        .candidates
        .iter()
        .map(|c| ReviewDecisionEntry {
            candidate_id: c.candidate_id.clone(),
            decision: "pending".into(),
            action: c.recommended_action.clone(),
            note: None,
        })
        .collect();
    ReconciliationReview {
        format_version: FORMAT_VERSION,
        doc_type: "spear.memory_reconciliation.review".into(),
        audit_id: audit.audit_id.clone(),
        audit_sha256: audit.sha256.clone(),
        reviewer: None,
        sealed_at: None,
        decisions,
        sha256: None,
    }
}

pub fn seal_review(
    audit: &ReconciliationAudit,
    mut review: ReconciliationReview,
    reviewer: &str,
) -> Result<ReconciliationReview, MemoryError> {
    let audit_val = serde_json::to_value(audit)?;
    if document_digest(&audit_val)? != audit.sha256 {
        return Err(MemoryError::Validation(
            "Audit document SHA-256 mismatch".into(),
        ));
    }
    if review.audit_id != audit.audit_id || review.audit_sha256 != audit.sha256 {
        return Err(MemoryError::Validation(
            "Review does not match audit".into(),
        ));
    }
    for d in &review.decisions {
        if !DECISIONS.contains(&d.decision.as_str()) {
            return Err(MemoryError::Validation(format!(
                "Invalid decision: {}",
                d.decision
            )));
        }
        if d.decision == "approve" && !APPLICABLE_ACTIONS.contains(&d.action.as_str()) {
            return Err(MemoryError::Validation(format!(
                "Invalid action: {}",
                d.action
            )));
        }
    }
    review.reviewer = Some(reviewer.to_string());
    review.sealed_at = Some(Utc::now().to_rfc3339());
    review.sha256 = None;
    let val = serde_json::to_value(&review)?;
    review.sha256 = Some(document_digest(&val)?);
    Ok(review)
}

pub fn apply_review(
    store: &MemoryStore,
    _db_conn: Option<&Connection>,
    audit: &ReconciliationAudit,
    review: &ReconciliationReview,
) -> Result<BTreeMap<String, usize>, MemoryError> {
    let Some(ref expected_seal) = review.sha256 else {
        return Err(MemoryError::Validation("Review is not sealed".into()));
    };
    let val = serde_json::to_value(review)?;
    if document_digest(&val)? != *expected_seal {
        return Err(MemoryError::Validation(
            "Review seal SHA-256 mismatch".into(),
        ));
    }
    let cand_map: HashMap<&str, &AuditCandidate> = audit
        .candidates
        .iter()
        .map(|c| (c.candidate_id.as_str(), c))
        .collect();
    let mut applied = 0usize;
    let mut deleted = 0usize;
    for d in &review.decisions {
        if d.decision != "approve" {
            continue;
        }
        let Some(cand) = cand_map.get(d.candidate_id.as_str()) else {
            continue;
        };
        match d.action.as_str() {
            "keep_first_retract_rest" => {
                for id in cand.memory_ids.iter().skip(1) {
                    if store.delete_by_id(&audit.principal_id, id)? {
                        deleted += 1;
                    }
                }
                applied += 1;
            }
            "expire_all" => {
                for id in &cand.memory_ids {
                    if store.delete_by_id(&audit.principal_id, id)? {
                        deleted += 1;
                    }
                }
                applied += 1;
            }
            _ => {
                applied += 1;
            }
        }
    }
    let mut summary = BTreeMap::new();
    summary.insert("applied_decisions".into(), applied);
    summary.insert("deleted_records".into(), deleted);
    Ok(summary)
}
