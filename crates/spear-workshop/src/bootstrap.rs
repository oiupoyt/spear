//! Deterministic bootstrap of the initial Spear Workshop, default @spear agent, and humans.

use chrono::Utc;
use serde::{Deserialize, Serialize};
use spear_core::domain::{
    AgentDefinitionId, AgentDefinitionRevisionId, AgentEnablementId, AgentId, AnyOpaqueId,
    ChannelAgentId, ChannelBindingId, ChannelId, ChannelMembershipId, EventEnvelope,
    ExternalIdentityId, OpaqueId, PrincipalId, RuntimeAssignmentId, RuntimeProfileId,
    WorkshopEventType, WorkshopId, WorkshopMembershipId,
};
use spear_store::event_store::{EventStoreError, WorkshopEventStore};
use spear_store::projection::CanonicalConversationProjection;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BootstrapHuman {
    pub display_name: String,
    pub role: String,
    pub transport: String,
    pub external_subject: String,
    pub external_channel_id: String,
    pub runtime_profile_id: Option<RuntimeProfileId>,
    pub handle: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BootstrapResult {
    pub workshop_id: WorkshopId,
    pub default_agent_id: AgentId,
    pub default_agent_definition_id: AgentDefinitionId,
    pub humans: Vec<(PrincipalId, ChannelId)>,
}

pub fn normalize_human_handle(raw: &str) -> String {
    let cleaned: String = raw
        .trim()
        .to_ascii_lowercase()
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect();
    let trimmed = cleaned.trim_matches('_');
    let mut out = if trimmed.is_empty() || !trimmed.chars().next().unwrap().is_ascii_alphabetic() {
        format!("u_{trimmed}")
    } else {
        trimmed.to_string()
    };
    out.truncate(32);
    out
}

pub fn ensure_workshop_bootstrapped(
    store: &WorkshopEventStore,
    workshop_name: &str,
    humans: &[BootstrapHuman],
    default_runtime_profile: Option<&RuntimeProfileId>,
) -> Result<BootstrapResult, EventStoreError> {
    // Check if workshop already exists
    let existing_wsp: Option<String> = {
        let conn = store.connection().lock().unwrap();
        conn.query_row("SELECT id FROM workshops LIMIT 1", [], |r| r.get(0))
            .ok()
    };

    let workshop_id = match existing_wsp {
        Some(id) => WorkshopId::parse(&id)?,
        None => WorkshopId::new(),
    };
    let now = Utc::now();

    let append_if_new = |env: EventEnvelope| -> Result<(), EventStoreError> {
        let _ = store.append(&env)?;
        Ok(())
    };

    append_if_new(EventEnvelope::create(
        WorkshopEventType::WorkshopCreated.as_str(),
        1,
        workshop_id.clone(),
        "workshop",
        AnyOpaqueId::from(&workshop_id),
        now,
        serde_json::json!({"name": workshop_name}),
        None,
        None,
        Some("workshop-bootstrap:v1:workshop".into()),
        None,
    )?)?;

    // Default @spear agent
    let agent_principal = PrincipalId::from_derived(&workshop_id, "agent:spear:principal")?;
    let agent_id = AgentId::from_derived(&workshop_id, "agent:spear")?;
    let def_id = AgentDefinitionId::from_derived(&workshop_id, "agent_def:spear")?;
    let rev_id = AgentDefinitionRevisionId::from_derived(&workshop_id, "agent_rev:spear:1")?;

    append_if_new(EventEnvelope::create(
        WorkshopEventType::PrincipalCreated.as_str(),
        1,
        workshop_id.clone(),
        "principal",
        AnyOpaqueId::from(&agent_principal),
        now,
        serde_json::json!({"kind": "agent", "display_name": "Spear"}),
        None,
        None,
        Some("workshop-bootstrap:v1:spear-principal".into()),
        None,
    )?)?;

    append_if_new(EventEnvelope::create(
        WorkshopEventType::AgentCreated.as_str(),
        1,
        workshop_id.clone(),
        "agent",
        AnyOpaqueId::from(&agent_id),
        now,
        serde_json::json!({"principal_id": agent_principal.as_str(), "name": "Spear"}),
        None,
        None,
        Some("workshop-bootstrap:v1:spear-agent".into()),
        None,
    )?)?;

    append_if_new(EventEnvelope::create(
        WorkshopEventType::AgentDefinitionCreated.as_str(),
        1,
        workshop_id.clone(),
        "agent_definition",
        AnyOpaqueId::from(&def_id),
        now,
        serde_json::json!({
            "agent_id": agent_id.as_str(),
            "handle": "spear",
            "display_name": "Spear",
            "description": "Spear's base coding and collaboration agent.",
            "presentation": {}
        }),
        None,
        None,
        Some("workshop-bootstrap:v1:spear-def".into()),
        None,
    )?)?;

    append_if_new(EventEnvelope::create(
        WorkshopEventType::AgentDefinitionRevisionAdded.as_str(),
        1,
        workshop_id.clone(),
        "agent_definition_revision",
        AnyOpaqueId::from(&rev_id),
        now,
        serde_json::json!({
            "agent_definition_id": def_id.as_str(),
            "revision_number": 1,
            "purpose": "General coding, workspace automation, and collaboration.",
            "instructions": "You are Spear, a persistent engineering teammate running locally.",
            "capabilities": ["context_read", "reaction", "progress_publish", "thread_reply", "artifact_publish", "agent_delegation"],
            "collaboration_operations": ["context_read", "reaction", "progress_publish", "thread_reply", "artifact_publish", "agent_delegation"]
        }),
        None,
        None,
        Some("workshop-bootstrap:v1:spear-rev-1".into()),
        None,
    )?)?;

    append_if_new(EventEnvelope::create(
        WorkshopEventType::AgentDefinitionRevisionActivated.as_str(),
        1,
        workshop_id.clone(),
        "agent_definition",
        AnyOpaqueId::from(&def_id),
        now,
        serde_json::json!({"revision_id": rev_id.as_str()}),
        None,
        None,
        Some("workshop-bootstrap:v1:spear-activate-1".into()),
        None,
    )?)?;

    let mut human_pairs = Vec::new();
    for h in humans {
        let key = format!("human:{}:{}", h.transport, h.external_subject);
        let prn = PrincipalId::from_derived(&workshop_id, &key)?;
        let handle = h
            .handle
            .as_deref()
            .map(normalize_human_handle)
            .unwrap_or_else(|| normalize_human_handle(&h.display_name));
        let wmb = WorkshopMembershipId::from_derived(&workshop_id, &format!("wmb:{key}"))?;
        let xid = ExternalIdentityId::from_derived(&workshop_id, &format!("xid:{key}"))?;
        let chn = ChannelId::from_derived(&workshop_id, &format!("dm:{key}"))?;
        let chm_h = ChannelMembershipId::from_derived(&workshop_id, &format!("chm:h:{key}"))?;
        let chm_a = ChannelMembershipId::from_derived(&workshop_id, &format!("chm:a:{key}"))?;
        let cbd = ChannelBindingId::from_derived(&workshop_id, &format!("cbd:{key}"))?;
        let aen = AgentEnablementId::from_derived(&workshop_id, &format!("aen:{key}"))?;
        let cag = ChannelAgentId::from_derived(&workshop_id, &format!("cag:{key}"))?;
        let rta = RuntimeAssignmentId::from_derived(&workshop_id, &format!("rta:{key}"))?;
        let rtp = h
            .runtime_profile_id
            .clone()
            .or_else(|| default_runtime_profile.cloned())
            .unwrap_or_else(|| {
                RuntimeProfileId::from_derived(&workshop_id, &format!("rtp:{key}")).unwrap()
            });

        append_if_new(EventEnvelope::create(
            WorkshopEventType::PrincipalCreated.as_str(),
            2,
            workshop_id.clone(),
            "principal",
            AnyOpaqueId::from(&prn),
            now,
            serde_json::json!({"kind": "human", "display_name": h.display_name, "handle": handle}),
            None,
            None,
            Some(format!("workshop-bootstrap:v1:prn:{key}")),
            None,
        )?)?;
        append_if_new(EventEnvelope::create(
            WorkshopEventType::WorkshopMemberAdded.as_str(),
            1,
            workshop_id.clone(),
            "workshop_membership",
            AnyOpaqueId::from(&wmb),
            now,
            serde_json::json!({"principal_id": prn.as_str(), "role": h.role}),
            None,
            None,
            Some(format!("workshop-bootstrap:v1:wmb:{key}")),
            None,
        )?)?;
        append_if_new(EventEnvelope::create(
            WorkshopEventType::ExternalIdentityBound.as_str(),
            1,
            workshop_id.clone(),
            "external_identity",
            AnyOpaqueId::from(&xid),
            now,
            serde_json::json!({"principal_id": prn.as_str(), "provider": h.transport, "external_subject": h.external_subject}),
            None,
            None,
            Some(format!("workshop-bootstrap:v1:xid:{key}")),
            None,
        )?)?;
        append_if_new(EventEnvelope::create(
            WorkshopEventType::ChannelCreated.as_str(),
            1,
            workshop_id.clone(),
            "channel",
            AnyOpaqueId::from(&chn),
            now,
            serde_json::json!({"kind": "direct", "name": format!("Spear DM ({})", h.display_name)}),
            None,
            Some(prn.clone()),
            Some(format!("workshop-bootstrap:v1:chn:{key}")),
            None,
        )?)?;
        append_if_new(EventEnvelope::create(
            WorkshopEventType::ChannelMemberAdded.as_str(),
            1,
            workshop_id.clone(),
            "channel_membership",
            AnyOpaqueId::from(&chm_h),
            now,
            serde_json::json!({"channel_id": chn.as_str(), "principal_id": prn.as_str(), "role": "owner"}),
            None,
            None,
            Some(format!("workshop-bootstrap:v1:chm-h:{key}")),
            None,
        )?)?;
        append_if_new(EventEnvelope::create(
            WorkshopEventType::ChannelMemberAdded.as_str(),
            1,
            workshop_id.clone(),
            "channel_membership",
            AnyOpaqueId::from(&chm_a),
            now,
            serde_json::json!({"channel_id": chn.as_str(), "principal_id": agent_principal.as_str(), "role": "participant"}),
            None,
            None,
            Some(format!("workshop-bootstrap:v1:chm-a:{key}")),
            None,
        )?)?;
        append_if_new(EventEnvelope::create(
            WorkshopEventType::TransportChannelBound.as_str(),
            1,
            workshop_id.clone(),
            "channel_binding",
            AnyOpaqueId::from(&cbd),
            now,
            serde_json::json!({"channel_id": chn.as_str(), "transport": h.transport, "external_channel_id": h.external_channel_id}),
            None,
            None,
            Some(format!("workshop-bootstrap:v1:cbd:{key}")),
            None,
        )?)?;
        append_if_new(EventEnvelope::create(
            WorkshopEventType::PrincipalAgentEnabled.as_str(),
            1,
            workshop_id.clone(),
            "principal_agent_enablement",
            AnyOpaqueId::from(&aen),
            now,
            serde_json::json!({
                "principal_id": prn.as_str(),
                "agent_definition_id": def_id.as_str(),
                "agent_id": agent_id.as_str(),
                "direct_channel_id": chn.as_str(),
                "runtime_profile_id": rtp.as_str()
            }),
            None,
            Some(prn.clone()),
            Some(format!("workshop-bootstrap:v1:aen:{key}")),
            None,
        )?)?;
        append_if_new(EventEnvelope::create(
            WorkshopEventType::ChannelAgentAttached.as_str(),
            1,
            workshop_id.clone(),
            "channel_agent",
            AnyOpaqueId::from(&cag),
            now,
            serde_json::json!({
                "channel_id": chn.as_str(),
                "agent_id": agent_id.as_str(),
                "sponsor_principal_id": prn.as_str(),
                "sponsored_runtime_profile_id": rtp.as_str()
            }),
            None,
            Some(prn.clone()),
            Some(format!("workshop-bootstrap:v1:cag:{key}")),
            None,
        )?)?;
        append_if_new(EventEnvelope::create(
            WorkshopEventType::RuntimeProfileAssigned.as_str(),
            1,
            workshop_id.clone(),
            "runtime_assignment",
            AnyOpaqueId::from(&rta),
            now,
            serde_json::json!({
                "channel_id": chn.as_str(),
                "agent_id": agent_id.as_str(),
                "runtime_profile_id": rtp.as_str()
            }),
            None,
            None,
            Some(format!("workshop-bootstrap:v1:rta:{key}")),
            None,
        )?)?;

        human_pairs.push((prn, chn));
    }

    store.project_pending(&CanonicalConversationProjection)?;

    Ok(BootstrapResult {
        workshop_id,
        default_agent_id: agent_id,
        default_agent_definition_id: def_id,
        humans: human_pairs,
    })
}
