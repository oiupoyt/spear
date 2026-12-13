//! Canonical collaboration projection (`canonical_conversations`, v34) for Workshop events.

use crate::event_store::{EventStoreError, Projection, StoredEvent, format_timestamp};
use rusqlite::{Connection, OptionalExtension, params};
use serde_json::Value;
use spear_core::domain::OpaqueId;
use std::collections::BTreeSet;

pub const CANONICAL_PROJECTION_NAME: &str = "canonical_conversations";
pub const CANONICAL_PROJECTION_VERSION: i64 = 34;

const MEMORY_VECTOR_OUTCOME_TABLES: &[(&str, &str, &str)] = &[
    (
        "memory_fact_vector_operations",
        "canonical_rebuild_memory_fact_vector_outcomes",
        "claim_id",
    ),
    (
        "memory_episode_vector_operations",
        "canonical_rebuild_memory_episode_vector_outcomes",
        "episode_id",
    ),
];

const MEMORY_VECTOR_OUTCOME_COLUMNS: &[&str] = &[
    "status",
    "memory_id",
    "attempt_count",
    "last_error_code",
    "updated_at",
    "completed_at",
];

const RESET_TABLE_ORDER: &[&str] = &[
    "memory_fact_vector_operations",
    "memory_episode_vector_operations",
    "memory_episode_followups",
    "memory_episodes",
    "memory_fact_lifecycle_events",
    "memory_fact_revision_states",
    "memory_fact_revisions",
    "memory_fact_claims",
    "standing_observation_publications",
    "channel_agent_observation_states",
    "channel_agent_standings",
    "channel_standing_participation_policies",
    "deliveries",
    "collaboration_publication_receipts",
    "artifacts",
    "agent_delegations",
    "message_reactions",
    "collaboration_reaction_receipts",
    "collaboration_operation_decisions",
    "collaboration_grants",
    "run_context_manifests",
    "run_attempts",
    "runs",
    "human_notification_adapter_delivery_decisions",
    "human_notification_publications",
    "human_notifications",
    "principal_avatars",
    "principal_direct_message_archives",
    "thread_read_positions",
    "channel_read_positions",
    "messages",
    "principal_agent_enablements",
    "channel_agent_dismissals",
    "channel_agent_runtime_assignments",
    "channel_agents",
    "agent_definition_revisions",
    "agent_collaboration_owner_policies",
    "agent_definitions",
    "channel_bindings",
    "channel_memberships",
    "channels",
    "agents",
    "human_handles",
    "workshop_memberships",
    "external_identities",
    "principals",
    "workshops",
];

#[derive(Debug, Default, Clone, Copy)]
pub struct CanonicalConversationProjection;

fn existing_tables(conn: &Connection, temp: bool) -> Result<BTreeSet<String>, EventStoreError> {
    let sql = if temp {
        "SELECT name FROM sqlite_temp_master WHERE type = 'table'"
    } else {
        "SELECT name FROM sqlite_master WHERE type = 'table'"
    };
    let mut stmt = conn.prepare(sql)?;
    let rows = stmt.query_map([], |r| r.get::<_, String>(0))?;
    let mut set = BTreeSet::new();
    for r in rows {
        set.insert(r?);
    }
    Ok(set)
}

fn table_has_column(conn: &Connection, table: &str, col: &str) -> Result<bool, EventStoreError> {
    let mut stmt = conn.prepare(&format!("PRAGMA table_info({table})"))?;
    let rows = stmt.query_map([], |r| r.get::<_, String>(1))?;
    for r in rows {
        if r? == col {
            return Ok(true);
        }
    }
    Ok(false)
}

fn req_str<'a>(payload: &'a Value, key: &str) -> Result<&'a str, EventStoreError> {
    payload
        .get(key)
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            EventStoreError::InvalidState(format!(
                "Workshop event payload requires non-empty {key:?}"
            ))
        })
}

fn opt_str<'a>(payload: &'a Value, key: &str) -> Option<&'a str> {
    payload.get(key).and_then(Value::as_str)
}

impl Projection for CanonicalConversationProjection {
    fn name(&self) -> &str {
        CANONICAL_PROJECTION_NAME
    }

    fn version(&self) -> i64 {
        CANONICAL_PROJECTION_VERSION
    }

    fn prepare_rebuild(&self, conn: &Connection) -> Result<(), EventStoreError> {
        conn.execute_batch("PRAGMA defer_foreign_keys = ON")?;
        let tables = existing_tables(conn, false)?;
        for &(table, snapshot, item_col) in MEMORY_VECTOR_OUTCOME_TABLES {
            if !tables.contains(table) {
                continue;
            }
            conn.execute_batch(&format!("DROP TABLE IF EXISTS temp.{snapshot}"))?;
            let cols = MEMORY_VECTOR_OUTCOME_COLUMNS.join(", ");
            conn.execute_batch(&format!(
                "CREATE TEMP TABLE {snapshot} AS SELECT event_position, {item_col}, {cols} FROM {table}"
            ))?;
        }
        if tables.contains("agent_provisioning_operations") {
            conn.execute_batch(
                r#"
                DROP TABLE IF EXISTS temp.canonical_rebuild_agent_provisioning_receipts;
                DROP TABLE IF EXISTS temp.canonical_rebuild_agent_provisioning_operations;
                CREATE TEMP TABLE canonical_rebuild_agent_provisioning_operations AS SELECT * FROM agent_provisioning_operations;
                CREATE TEMP TABLE canonical_rebuild_agent_provisioning_receipts AS SELECT * FROM agent_provisioning_stage_receipts;
                DELETE FROM agent_provisioning_stage_receipts;
                DELETE FROM agent_provisioning_operations;
                "#,
            )?;
        }
        Ok(())
    }

    fn reset(&self, conn: &Connection) -> Result<(), EventStoreError> {
        let tables = existing_tables(conn, false)?;
        if tables.contains("agent_definitions") {
            conn.execute("UPDATE agent_definitions SET active_revision_id = NULL", [])?;
        }
        if tables.contains("runs") && table_has_column(conn, "runs", "parent_run_id")? {
            conn.execute("UPDATE runs SET parent_run_id = NULL", [])?;
        }
        if tables.contains("memory_fact_revisions") {
            conn.execute(
                "UPDATE memory_fact_revisions SET supersedes_revision_id = NULL",
                [],
            )?;
        }
        if tables.contains("messages")
            && table_has_column(conn, "messages", "collaboration_grant_id")?
        {
            conn.execute(
                "UPDATE messages SET agent_definition_revision_id = NULL, run_id = NULL, run_attempt_id = NULL, collaboration_grant_id = NULL, collaboration_operation = NULL",
                [],
            )?;
        }
        for table in RESET_TABLE_ORDER {
            if tables.contains(*table) {
                conn.execute(&format!("DELETE FROM {table}"), [])?;
            }
        }
        Ok(())
    }

    fn finish_rebuild(&self, conn: &Connection) -> Result<(), EventStoreError> {
        let temp_tables = existing_tables(conn, true)?;
        for &(table, snapshot, item_col) in MEMORY_VECTOR_OUTCOME_TABLES {
            if !temp_tables.contains(snapshot) {
                continue;
            }
            let match_sql = format!(
                "FROM {snapshot} saved WHERE saved.event_position = {table}.event_position AND saved.{item_col} = {table}.{item_col}"
            );
            let assigns: Vec<String> = MEMORY_VECTOR_OUTCOME_COLUMNS
                .iter()
                .map(|c| format!("{c} = (SELECT saved.{c} {match_sql})"))
                .collect();
            conn.execute_batch(&format!(
                "UPDATE {table} SET {} WHERE EXISTS (SELECT 1 {match_sql}); DROP TABLE {snapshot};",
                assigns.join(", ")
            ))?;
        }
        if temp_tables.contains("canonical_rebuild_agent_provisioning_operations") {
            conn.execute_batch(
                r#"
                INSERT INTO agent_provisioning_operations SELECT * FROM canonical_rebuild_agent_provisioning_operations;
                INSERT INTO agent_provisioning_stage_receipts SELECT * FROM canonical_rebuild_agent_provisioning_receipts;
                DROP TABLE canonical_rebuild_agent_provisioning_receipts;
                DROP TABLE canonical_rebuild_agent_provisioning_operations;
                "#,
            )?;
        }
        Ok(())
    }

    fn apply(&self, conn: &Connection, event: &StoredEvent) -> Result<(), EventStoreError> {
        let env = &event.envelope;
        let payload = &env.payload;
        let occurred_at = format_timestamp(env.occurred_at);
        let pos = event.position;
        let agg = env.aggregate_id.as_str();
        let wsp = env.workshop_id.as_str();

        match env.event_type.as_str() {
            "workshop.created" => {
                let name = req_str(payload, "name")?;
                conn.execute(
                    "INSERT INTO workshops (id, name, created_at) VALUES (?1, ?2, ?3)",
                    params![agg, name, occurred_at],
                )?;
            }
            "workshop.member_added" => {
                let principal_id = req_str(payload, "principal_id")?;
                let role = req_str(payload, "role")?;
                conn.execute(
                    "INSERT INTO workshop_memberships (id, workshop_id, principal_id, role, created_at) VALUES (?1, ?2, ?3, ?4, ?5)",
                    params![agg, wsp, principal_id, role, occurred_at],
                )?;
            }
            "principal.created" => {
                let kind = req_str(payload, "kind")?;
                let display_name = req_str(payload, "display_name")?;
                conn.execute(
                    "INSERT INTO principals (id, kind, display_name, created_at) VALUES (?1, ?2, ?3, ?4)",
                    params![agg, kind, display_name, occurred_at],
                )?;
                if let Some(handle) = opt_str(payload, "handle") {
                    conn.execute(
                        "INSERT INTO human_handles (workshop_id, principal_id, handle, created_at, created_event_position) VALUES (?1, ?2, ?3, ?4, ?5)",
                        params![wsp, agg, handle.to_ascii_lowercase(), occurred_at, pos],
                    )?;
                }
            }
            "principal.handle_assigned" => {
                let handle = req_str(payload, "handle")?;
                conn.execute(
                    "INSERT INTO human_handles (workshop_id, principal_id, handle, created_at, created_event_position) VALUES (?1, ?2, ?3, ?4, ?5)",
                    params![wsp, agg, handle.to_ascii_lowercase(), occurred_at, pos],
                )?;
            }
            "principal.display_name_changed" => {
                let display_name = req_str(payload, "display_name")?;
                conn.execute(
                    "UPDATE principals SET display_name = ?1, display_name_state_version = display_name_state_version + 1, display_name_event_position = ?2 WHERE id = ?3",
                    params![display_name, pos, agg],
                )?;
            }
            "principal.avatar_changed" => {
                let cleared = payload
                    .get("cleared")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                let state_version = payload
                    .get("state_version")
                    .and_then(Value::as_i64)
                    .unwrap_or(1);
                if cleared {
                    conn.execute(
                        "INSERT INTO principal_avatars (principal_id, state_version, active, media_type, byte_size, width, height, sha256, event_position) VALUES (?1, ?2, 0, NULL, NULL, NULL, NULL, NULL, ?3) ON CONFLICT(principal_id) DO UPDATE SET state_version = excluded.state_version, active = 0, media_type = NULL, byte_size = NULL, width = NULL, height = NULL, sha256 = NULL, event_position = excluded.event_position",
                        params![agg, state_version, pos],
                    )?;
                } else {
                    let media_type = req_str(payload, "media_type")?;
                    let byte_size = payload
                        .get("byte_size")
                        .and_then(Value::as_i64)
                        .unwrap_or(1);
                    let width = payload.get("width").and_then(Value::as_i64).unwrap_or(1);
                    let height = payload.get("height").and_then(Value::as_i64).unwrap_or(1);
                    let sha256 = req_str(payload, "sha256")?;
                    conn.execute(
                        "INSERT INTO principal_avatars (principal_id, state_version, active, media_type, byte_size, width, height, sha256, event_position) VALUES (?1, ?2, 1, ?3, ?4, ?5, ?6, ?7, ?8) ON CONFLICT(principal_id) DO UPDATE SET state_version = excluded.state_version, active = 1, media_type = excluded.media_type, byte_size = excluded.byte_size, width = excluded.width, height = excluded.height, sha256 = excluded.sha256, event_position = excluded.event_position",
                        params![agg, state_version, media_type, byte_size, width, height, sha256, pos],
                    )?;
                }
            }
            "external_identity.bound" => {
                let principal_id = req_str(payload, "principal_id")?;
                let provider = req_str(payload, "provider")?;
                let external_subject = req_str(payload, "external_subject")?;
                conn.execute(
                    "INSERT INTO external_identities (id, principal_id, provider, external_subject, created_at) VALUES (?1, ?2, ?3, ?4, ?5)",
                    params![agg, principal_id, provider, external_subject, occurred_at],
                )?;
            }
            "channel.created" => {
                let kind = req_str(payload, "kind")?;
                let name = opt_str(payload, "name");
                conn.execute(
                    "INSERT INTO channels (id, workshop_id, kind, name, created_at) VALUES (?1, ?2, ?3, ?4, ?5)",
                    params![agg, wsp, kind, name, occurred_at],
                )?;
            }
            "channel.archived" | "channel.restored" => {
                let archived_at = if env.event_type == "channel.archived" {
                    Some(occurred_at.as_str())
                } else {
                    None
                };
                conn.execute(
                    "UPDATE channels SET archived_at = ?1, lifecycle_event_position = ?2 WHERE id = ?3",
                    params![archived_at, pos, agg],
                )?;
            }
            "principal_direct_message.archived" => {
                let principal_id = req_str(payload, "principal_id")?;
                let channel_id = req_str(payload, "channel_id")?;
                conn.execute(
                    "INSERT INTO principal_direct_message_archives (principal_id, channel_id, archived_at, archived_event_position) VALUES (?1, ?2, ?3, ?4) ON CONFLICT(principal_id, channel_id) DO UPDATE SET archived_at = excluded.archived_at, archived_event_position = excluded.archived_event_position",
                    params![principal_id, channel_id, occurred_at, pos],
                )?;
            }
            "principal_direct_message.restored" => {
                let principal_id = req_str(payload, "principal_id")?;
                let channel_id = req_str(payload, "channel_id")?;
                conn.execute(
                    "DELETE FROM principal_direct_message_archives WHERE principal_id = ?1 AND channel_id = ?2",
                    params![principal_id, channel_id],
                )?;
            }
            "channel.member_added" => {
                let channel_id = req_str(payload, "channel_id")?;
                let principal_id = req_str(payload, "principal_id")?;
                let role = req_str(payload, "role")?;
                conn.execute(
                    "INSERT INTO channel_memberships (id, channel_id, principal_id, role, created_at) VALUES (?1, ?2, ?3, ?4, ?5)",
                    params![agg, channel_id, principal_id, role, occurred_at],
                )?;
                conn.execute(
                    "UPDATE channels SET membership_event_position = ?1 WHERE id = ?2",
                    params![pos, channel_id],
                )?;
            }
            "channel.member_removed" => {
                let channel_id = req_str(payload, "channel_id")?;
                let principal_id = req_str(payload, "principal_id")?;
                conn.execute(
                    "DELETE FROM channel_memberships WHERE channel_id = ?1 AND principal_id = ?2",
                    params![channel_id, principal_id],
                )?;
                conn.execute(
                    "DELETE FROM channel_read_positions WHERE channel_id = ?1 AND principal_id = ?2",
                    params![channel_id, principal_id],
                )?;
                conn.execute(
                    "DELETE FROM thread_read_positions WHERE channel_id = ?1 AND principal_id = ?2",
                    params![channel_id, principal_id],
                )?;
                conn.execute(
                    "UPDATE channels SET membership_event_position = ?1 WHERE id = ?2",
                    params![pos, channel_id],
                )?;
            }
            "transport.channel_bound" => {
                let channel_id = req_str(payload, "channel_id")?;
                let transport = req_str(payload, "transport")?;
                let external_channel_id = req_str(payload, "external_channel_id")?;
                conn.execute(
                    "INSERT INTO channel_bindings (id, channel_id, transport, external_channel_id, created_at) VALUES (?1, ?2, ?3, ?4, ?5)",
                    params![agg, channel_id, transport, external_channel_id, occurred_at],
                )?;
            }
            "agent.created" => {
                let principal_id = req_str(payload, "principal_id")?;
                let name = req_str(payload, "name")?;
                conn.execute(
                    "INSERT INTO agents (id, workshop_id, principal_id, name, created_at) VALUES (?1, ?2, ?3, ?4, ?5)",
                    params![agg, wsp, principal_id, name, occurred_at],
                )?;
            }
            "agent_definition.created" => {
                let agent_id = req_str(payload, "agent_id")?;
                let handle = req_str(payload, "handle")?;
                let display_name = req_str(payload, "display_name")?;
                let description = opt_str(payload, "description").unwrap_or("");
                let presentation_json = payload
                    .get("presentation")
                    .map(|v| serde_json::to_string(v).unwrap_or_else(|_| "{}".into()))
                    .unwrap_or_else(|| "{}".into());
                let owner_principal_id = opt_str(payload, "owner_principal_id");
                let owner_runtime_profile_id = opt_str(payload, "owner_runtime_profile_id");
                let owner_direct_channel_id = opt_str(payload, "owner_direct_channel_id");
                conn.execute(
                    "INSERT INTO agent_definitions (id, workshop_id, agent_id, handle, display_name, description, presentation_json, lifecycle_state, created_at, created_event_position, owner_principal_id, owner_runtime_profile_id, owner_direct_channel_id, authority_event_position) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, 'draft', ?8, ?9, ?10, ?11, ?12, ?13)",
                    params![
                        agg,
                        wsp,
                        agent_id,
                        handle,
                        display_name,
                        description,
                        presentation_json,
                        occurred_at,
                        pos,
                        owner_principal_id,
                        owner_runtime_profile_id,
                        owner_direct_channel_id,
                        owner_principal_id.map(|_| pos),
                    ],
                )?;
            }
            "agent_definition.revision_added" => {
                let def_id = req_str(payload, "agent_definition_id")?;
                let rev_num = payload
                    .get("revision_number")
                    .and_then(Value::as_i64)
                    .unwrap_or(1);
                let purpose = opt_str(payload, "purpose").unwrap_or("");
                let instructions = opt_str(payload, "instructions").unwrap_or("");
                let caps_json = payload
                    .get("capabilities")
                    .map(|v| serde_json::to_string(v).unwrap_or_else(|_| "[]".into()))
                    .unwrap_or_else(|| "[]".into());
                let collab_json = payload
                    .get("collaboration_operations")
                    .map(|v| serde_json::to_string(v).unwrap_or_else(|_| "[]".into()))
                    .unwrap_or_else(|| "[]".into());
                conn.execute(
                    "INSERT INTO agent_definition_revisions (id, agent_definition_id, revision_number, purpose, instructions, capabilities_json, created_at, created_event_position, collaboration_operations_json) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
                    params![agg, def_id, rev_num, purpose, instructions, caps_json, occurred_at, pos, collab_json],
                )?;
            }
            "agent_definition.revision_activated" => {
                let rev_id = req_str(payload, "revision_id")?;
                conn.execute(
                    "UPDATE agent_definitions SET lifecycle_state = 'active', active_revision_id = ?1 WHERE id = ?2",
                    params![rev_id, agg],
                )?;
            }
            "agent_definition.archived" => {
                conn.execute(
                    "UPDATE agent_definitions SET lifecycle_state = 'archived' WHERE id = ?1",
                    params![agg],
                )?;
                conn.execute(
                    "UPDATE principal_agent_enablements SET lifecycle_state = 'disabled', updated_at = ?1, last_event_position = ?2 WHERE agent_definition_id = ?3",
                    params![occurred_at, pos, agg],
                )?;
            }
            "agent_definition.authority_assigned" => {
                let owner_principal_id = req_str(payload, "owner_principal_id")?;
                let owner_runtime_profile_id = req_str(payload, "owner_runtime_profile_id")?;
                let owner_direct_channel_id = opt_str(payload, "owner_direct_channel_id");
                conn.execute(
                    "UPDATE agent_definitions SET owner_principal_id = ?1, owner_runtime_profile_id = ?2, owner_direct_channel_id = COALESCE(?3, owner_direct_channel_id), authority_event_position = ?4 WHERE id = ?5",
                    params![owner_principal_id, owner_runtime_profile_id, owner_direct_channel_id, pos, agg],
                )?;
            }
            "agent_definition.collaboration_policy_set" => {
                let owner_principal_id = req_str(payload, "owner_principal_id")?;
                let allowed_json = payload
                    .get("allowed_operations")
                    .map(|v| serde_json::to_string(v).unwrap_or_else(|_| "[]".into()))
                    .unwrap_or_else(|| "[]".into());
                let policy_version = payload
                    .get("policy_version")
                    .and_then(Value::as_i64)
                    .unwrap_or(1);
                conn.execute(
                    "INSERT INTO agent_collaboration_owner_policies (agent_definition_id, owner_principal_id, allowed_operations_json, policy_version, updated_at, updated_event_position) VALUES (?1, ?2, ?3, ?4, ?5, ?6) ON CONFLICT(agent_definition_id) DO UPDATE SET allowed_operations_json = excluded.allowed_operations_json, policy_version = excluded.policy_version, updated_at = excluded.updated_at, updated_event_position = excluded.updated_event_position",
                    params![agg, owner_principal_id, allowed_json, policy_version, occurred_at, pos],
                )?;
            }
            "principal_agent.enabled" => {
                let principal_id = req_str(payload, "principal_id")?;
                let def_id = req_str(payload, "agent_definition_id")?;
                let agent_id = req_str(payload, "agent_id")?;
                let direct_channel_id = req_str(payload, "direct_channel_id")?;
                let runtime_profile_id = req_str(payload, "runtime_profile_id")?;
                conn.execute(
                    "INSERT INTO principal_agent_enablements (id, workshop_id, principal_id, agent_definition_id, agent_id, direct_channel_id, runtime_profile_id, lifecycle_state, created_at, updated_at, created_event_position, last_event_position) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, 'enabled', ?8, ?8, ?9, ?9) ON CONFLICT(principal_id, agent_definition_id) DO UPDATE SET runtime_profile_id = excluded.runtime_profile_id, lifecycle_state = 'enabled', updated_at = excluded.updated_at, last_event_position = excluded.last_event_position",
                    params![agg, wsp, principal_id, def_id, agent_id, direct_channel_id, runtime_profile_id, occurred_at, pos],
                )?;
            }
            "principal_agent.disabled" => {
                conn.execute(
                    "UPDATE principal_agent_enablements SET lifecycle_state = 'disabled', updated_at = ?1, last_event_position = ?2 WHERE id = ?3",
                    params![occurred_at, pos, agg],
                )?;
            }
            "principal_agent.runtime_changed" => {
                let runtime_profile_id = req_str(payload, "runtime_profile_id")?;
                conn.execute(
                    "UPDATE principal_agent_enablements SET runtime_profile_id = ?1, updated_at = ?2, last_event_position = ?3 WHERE id = ?4",
                    params![runtime_profile_id, occurred_at, pos, agg],
                )?;
            }
            "principal_agent.conversation_started" => {
                conn.execute(
                    "UPDATE principal_agent_enablements SET conversation_started_at = ?1, conversation_started_event_position = ?2, last_event_position = ?2 WHERE id = ?3",
                    params![occurred_at, pos, agg],
                )?;
            }
            "channel.agent_attached" => {
                let channel_id = req_str(payload, "channel_id")?;
                let agent_id = req_str(payload, "agent_id")?;
                let sponsor = opt_str(payload, "sponsor_principal_id");
                let rtp = opt_str(payload, "sponsored_runtime_profile_id");
                conn.execute(
                    "INSERT INTO channel_agents (id, channel_id, agent_id, created_at, sponsor_principal_id, sponsored_runtime_profile_id, attached_event_position) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7) ON CONFLICT(channel_id, agent_id) DO UPDATE SET detached_at = NULL, detached_event_position = NULL, sponsor_principal_id = COALESCE(excluded.sponsor_principal_id, channel_agents.sponsor_principal_id), sponsored_runtime_profile_id = COALESCE(excluded.sponsored_runtime_profile_id, channel_agents.sponsored_runtime_profile_id), attached_event_position = excluded.attached_event_position",
                    params![agg, channel_id, agent_id, occurred_at, sponsor, rtp, pos],
                )?;
            }
            "channel.agent_detached" => {
                let channel_id = req_str(payload, "channel_id")?;
                let agent_id = req_str(payload, "agent_id")?;
                conn.execute(
                    "UPDATE channel_agents SET detached_at = ?1, detached_event_position = ?2 WHERE channel_id = ?3 AND agent_id = ?4",
                    params![occurred_at, pos, channel_id, agent_id],
                )?;
            }
            "channel.agent_dismissed" => {
                let channel_id = req_str(payload, "channel_id")?;
                let agent_id = req_str(payload, "agent_id")?;
                let dismissed_by = req_str(payload, "dismissed_by_principal_id")?;
                let thread_root = opt_str(payload, "thread_root_message_id");
                conn.execute(
                    "INSERT INTO channel_agent_dismissals (id, channel_id, agent_id, dismissed_by_principal_id, thread_root_message_id, dismissed_at, created_event_position) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                    params![agg, channel_id, agent_id, dismissed_by, thread_root, occurred_at, pos],
                )?;
            }
            "runtime_profile.assigned" | "runtime_profile.reassigned" => {
                let channel_id = req_str(payload, "channel_id")?;
                let agent_id = req_str(payload, "agent_id")?;
                let runtime_profile_id = req_str(payload, "runtime_profile_id")?;
                conn.execute(
                    "INSERT INTO channel_agent_runtime_assignments (id, channel_id, agent_id, runtime_profile_id, created_at, created_event_position) VALUES (?1, ?2, ?3, ?4, ?5, ?6) ON CONFLICT(channel_id, agent_id) DO UPDATE SET runtime_profile_id = excluded.runtime_profile_id, created_event_position = excluded.created_event_position",
                    params![agg, channel_id, agent_id, runtime_profile_id, occurred_at, pos],
                )?;
            }
            "message.created" => {
                let channel_id = req_str(payload, "channel_id")?;
                let author_id = req_str(payload, "author_principal_id")?;
                let body = payload.get("body").and_then(Value::as_str).unwrap_or("");
                let reply_to = opt_str(payload, "reply_to_message_id");
                let thread_root = opt_str(payload, "thread_root_id");
                let mentions_json = payload
                    .get("mentions")
                    .map(|v| serde_json::to_string(v).unwrap_or_else(|_| "[]".into()))
                    .unwrap_or_else(|| "[]".into());
                conn.execute(
                    "INSERT INTO messages (id, channel_id, author_principal_id, reply_to_message_id, body, created_event_position, created_at, mentions_json, thread_root_id) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
                    params![agg, channel_id, author_id, reply_to, body, pos, occurred_at, mentions_json, thread_root],
                )?;
            }
            "message.reaction_added" => {
                let message_id = req_str(payload, "message_id")?;
                let principal_id = req_str(payload, "principal_id")?;
                let reaction = req_str(payload, "reaction")?;
                conn.execute(
                    "INSERT OR IGNORE INTO message_reactions (message_id, principal_id, reaction, created_at, created_event_position) VALUES (?1, ?2, ?3, ?4, ?5)",
                    params![message_id, principal_id, reaction, occurred_at, pos],
                )?;
            }
            "message.reaction_removed" => {
                let message_id = req_str(payload, "message_id")?;
                let principal_id = req_str(payload, "principal_id")?;
                let reaction = req_str(payload, "reaction")?;
                conn.execute(
                    "DELETE FROM message_reactions WHERE message_id = ?1 AND principal_id = ?2 AND reaction = ?3",
                    params![message_id, principal_id, reaction],
                )?;
            }
            "artifact.created" => {
                let channel_id = req_str(payload, "channel_id")?;
                let message_id = req_str(payload, "message_id")?;
                let created_by = req_str(payload, "created_by_principal_id")?;
                let kind = req_str(payload, "kind")?;
                let media_type = req_str(payload, "media_type")?;
                let byte_size = payload
                    .get("byte_size")
                    .and_then(Value::as_i64)
                    .unwrap_or(0);
                let sha256 = req_str(payload, "content_sha256")?;
                let orig_name = opt_str(payload, "original_filename");
                let storage_path = req_str(payload, "storage_path")?;
                let source_transport = req_str(payload, "source_transport")?;
                let source_unique_id = req_str(payload, "source_unique_id")?;
                conn.execute(
                    "INSERT INTO artifacts (id, workshop_id, channel_id, message_id, created_by_principal_id, kind, media_type, byte_size, content_sha256, original_filename, storage_path, source_transport, source_unique_id, created_event_position, created_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15)",
                    params![agg, wsp, channel_id, message_id, created_by, kind, media_type, byte_size, sha256, orig_name, storage_path, source_transport, source_unique_id, pos, occurred_at],
                )?;
            }
            "run.accepted" => {
                let channel_id = req_str(payload, "channel_id")?;
                let req_by = req_str(payload, "requested_by_principal_id")?;
                let agent_id = req_str(payload, "agent_id")?;
                let inbound_msg = req_str(payload, "inbound_message_id")?;
                let rev_id = opt_str(payload, "agent_definition_revision_id");
                let rtp_id = opt_str(payload, "runtime_profile_id");
                let sponsor_id = opt_str(payload, "sponsor_principal_id");
                let parent_run_id = opt_str(payload, "parent_run_id");
                let delegation_id = opt_str(payload, "delegation_id");
                let kind = opt_str(payload, "run_kind").unwrap_or("respond");
                conn.execute(
                    "INSERT INTO runs (id, workshop_id, channel_id, requested_by_principal_id, agent_id, inbound_message_id, status, accepted_at, last_event_position, agent_definition_revision_id, runtime_profile_id, sponsor_principal_id, parent_run_id, delegation_id, kind) VALUES (?1, ?2, ?3, ?4, ?5, ?6, 'accepted', ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14)",
                    params![agg, wsp, channel_id, req_by, agent_id, inbound_msg, occurred_at, pos, rev_id, rtp_id, sponsor_id, parent_run_id, delegation_id, kind],
                )?;
            }
            "run.started" => {
                conn.execute(
                    "UPDATE runs SET status = 'started', started_at = ?1, last_event_position = ?2 WHERE id = ?3",
                    params![occurred_at, pos, agg],
                )?;
            }
            "run.cancellation_requested" => {
                let code = opt_str(payload, "cancellation_code").unwrap_or("user_requested");
                conn.execute(
                    "UPDATE runs SET cancellation_requested_at = ?1, cancellation_code = ?2, last_event_position = ?3 WHERE id = ?4",
                    params![occurred_at, code, pos, agg],
                )?;
            }
            "run.completed" => {
                let res_msg = opt_str(payload, "result_message_id");
                let standing_outcome = opt_str(payload, "standing_outcome");
                conn.execute(
                    "UPDATE runs SET status = 'completed', terminal_at = ?1, result_message_id = COALESCE(?2, result_message_id), standing_outcome = COALESCE(?3, standing_outcome), last_event_position = ?4 WHERE id = ?5",
                    params![occurred_at, res_msg, standing_outcome, pos, agg],
                )?;
            }
            "run.failed" => {
                let code = opt_str(payload, "terminal_code").unwrap_or("failed");
                conn.execute(
                    "UPDATE runs SET status = 'failed', terminal_at = ?1, terminal_code = ?2, last_event_position = ?3 WHERE id = ?4",
                    params![occurred_at, code, pos, agg],
                )?;
            }
            "run.cancelled" => {
                let code = opt_str(payload, "terminal_code").unwrap_or("cancelled");
                conn.execute(
                    "UPDATE runs SET status = 'cancelled', terminal_at = ?1, terminal_code = ?2, last_event_position = ?3 WHERE id = ?4",
                    params![occurred_at, code, pos, agg],
                )?;
            }
            "run_attempt.granted" => {
                let run_id = req_str(payload, "run_id")?;
                let attempt_seq = payload
                    .get("attempt_sequence")
                    .and_then(Value::as_i64)
                    .unwrap_or(1);
                let owner_id = req_str(payload, "owner_id")?;
                let fence_token = payload
                    .get("fence_token")
                    .and_then(Value::as_i64)
                    .unwrap_or(attempt_seq);
                let backend = req_str(payload, "backend")?;
                let provider = opt_str(payload, "provider");
                let model = req_str(payload, "model")?;
                let contract = opt_str(payload, "execution_contract").unwrap_or("persistent_lane");
                let lease_expires_at = req_str(payload, "lease_expires_at")?;
                conn.execute(
                    "INSERT INTO run_attempts (id, run_id, attempt_sequence, owner_id, fence_token, status, backend, provider, model, execution_contract, granted_at, lease_expires_at, last_event_position) VALUES (?1, ?2, ?3, ?4, ?5, 'granted', ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
                    params![agg, run_id, attempt_seq, owner_id, fence_token, backend, provider, model, contract, occurred_at, lease_expires_at, pos],
                )?;
            }
            "run_attempt.started" => {
                conn.execute(
                    "UPDATE run_attempts SET status = 'started', started_at = ?1, last_event_position = ?2 WHERE id = ?3",
                    params![occurred_at, pos, agg],
                )?;
            }
            "run_attempt.lease_renewed" => {
                let lease_expires_at = req_str(payload, "lease_expires_at")?;
                conn.execute(
                    "UPDATE run_attempts SET lease_version = lease_version + 1, lease_expires_at = ?1, last_event_position = ?2 WHERE id = ?3",
                    params![lease_expires_at, pos, agg],
                )?;
            }
            "run_attempt.expired"
            | "run_attempt.interrupted"
            | "run_attempt.completed"
            | "run_attempt.failed"
            | "run_attempt.cancelled" => {
                let status = match env.event_type.as_str() {
                    "run_attempt.expired" => "expired",
                    "run_attempt.interrupted" => "interrupted",
                    "run_attempt.completed" => "completed",
                    "run_attempt.failed" => "failed",
                    _ => "cancelled",
                };
                let default_code = match status {
                    "expired" => Some("lease_expired"),
                    "interrupted" => Some("execution_interrupted"),
                    "completed" => None,
                    "failed" => Some("failed"),
                    _ => Some("cancelled"),
                };
                let terminal_code = opt_str(payload, "terminal_code").or(default_code);
                conn.execute(
                    "UPDATE run_attempts SET status = ?1, terminal_at = ?2, terminal_code = ?3, last_event_position = ?4 WHERE id = ?5",
                    params![status, occurred_at, terminal_code, pos, agg],
                )?;
            }
            "delivery.succeeded" | "delivery.failed" => {
                let message_id = req_str(payload, "message_id")?;
                let channel_id = req_str(payload, "channel_id")?;
                let binding_id = opt_str(payload, "channel_binding_id");
                let transport = req_str(payload, "transport")?;
                let mode = req_str(payload, "mode")?;
                let status = if env.event_type == "delivery.succeeded" {
                    "succeeded"
                } else {
                    "failed"
                };
                conn.execute(
                    "INSERT INTO deliveries (id, message_id, channel_id, channel_binding_id, transport, mode, status, created_at, updated_at, last_event_position) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?8, ?9) ON CONFLICT(id) DO UPDATE SET status = excluded.status, updated_at = excluded.updated_at, last_event_position = excluded.last_event_position",
                    params![agg, message_id, channel_id, binding_id, transport, mode, status, occurred_at, pos],
                )?;
            }
            "human_notification.created" => {
                let recipient = req_str(payload, "recipient_principal_id")?;
                let kind = req_str(payload, "kind")?;
                let source_msg = req_str(payload, "source_message_id")?;
                let source_ch = req_str(payload, "source_channel_id")?;
                let source_thread = opt_str(payload, "source_thread_root_id");
                conn.execute(
                    "INSERT INTO human_notifications (id, workshop_id, recipient_principal_id, kind, source_message_id, source_channel_id, source_thread_root_id, created_at, created_event_position, last_event_position) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?9)",
                    params![agg, wsp, recipient, kind, source_msg, source_ch, source_thread, occurred_at, pos],
                )?;
            }
            "human_notification.read" => {
                conn.execute(
                    "UPDATE human_notifications SET read_at = ?1, read_event_position = ?2, state_version = state_version + 1, last_event_position = ?2 WHERE id = ?3",
                    params![occurred_at, pos, agg],
                )?;
            }
            "human_notification.unread" => {
                conn.execute(
                    "UPDATE human_notifications SET read_at = NULL, read_event_position = NULL, state_version = state_version + 1, last_event_position = ?1 WHERE id = ?2",
                    params![pos, agg],
                )?;
            }
            // Non-projected or specialized domain events (handled by direct service tables or no-op replay)
            "scheduled_job.created"
            | "scheduled_job.updated"
            | "scheduled_job.cancelled"
            | "scheduled_job.deactivated"
            | "delivery.requested" => {}
            _ => {
                // Remaining specialized Workshop domain events (standing participation,
                // collaboration receipts, read positions, memory lifecycle/episodes, delegations)
                // are handled incrementally via their dedicated domain stores / services.
                let _ = conn
                    .query_row("SELECT 1", [], |r| r.get::<_, i64>(0))
                    .optional()?;
            }
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::event_store::WorkshopEventStore;
    use chrono::Utc;
    use spear_core::domain::{
        AnyOpaqueId, ChannelId, EventEnvelope, OpaqueId, PrincipalId, WorkshopEventType, WorkshopId,
    };
    use tempfile::NamedTempFile;

    #[test]
    fn projects_and_rebuilds_canonical_graph() {
        let f = NamedTempFile::new().unwrap();
        let store = WorkshopEventStore::open(f.path()).unwrap();
        let wsp = WorkshopId::new();
        let prn = PrincipalId::new();
        let chn = ChannelId::new();
        let now = Utc::now();

        store
            .append(
                &EventEnvelope::create(
                    WorkshopEventType::WorkshopCreated.as_str(),
                    1,
                    wsp.clone(),
                    "workshop",
                    AnyOpaqueId::from(&wsp),
                    now,
                    serde_json::json!({"name": "Spear Workshop"}),
                    None,
                    None,
                    Some("w1".into()),
                    None,
                )
                .unwrap(),
            )
            .unwrap();

        store
            .append(
                &EventEnvelope::create(
                    WorkshopEventType::PrincipalCreated.as_str(),
                    2,
                    wsp.clone(),
                    "principal",
                    AnyOpaqueId::from(&prn),
                    now,
                    serde_json::json!({"kind": "human", "display_name": "Alice", "handle": "alice"}),
                    None,
                    None,
                    Some("p1".into()),
                    None,
                )
                .unwrap(),
            )
            .unwrap();

        store
            .append(
                &EventEnvelope::create(
                    WorkshopEventType::ChannelCreated.as_str(),
                    1,
                    wsp.clone(),
                    "channel",
                    AnyOpaqueId::from(&chn),
                    now,
                    serde_json::json!({"kind": "group", "name": "general"}),
                    None,
                    Some(prn),
                    Some("c1".into()),
                    None,
                )
                .unwrap(),
            )
            .unwrap();

        let cp = store
            .rebuild_projection(&CanonicalConversationProjection)
            .unwrap();
        assert_eq!(cp.last_position, 3);

        let conn = store.connection().lock().unwrap();
        let ch_name: String = conn
            .query_row(
                "SELECT name FROM channels WHERE id = ?1",
                params![chn.as_str()],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(ch_name, "general");
    }
}
