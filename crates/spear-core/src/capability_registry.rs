//! Capability registry and transport-neutral authorization boundaries.

use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuthorityScope {
    Public,
    Principal,
    Conversation,
    PrincipalAgent,
    AgentOwner,
    ChannelMember,
    ChannelOwner,
    Administrator,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConfirmationPolicy {
    None,
    ContextDependent,
    Required,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AdapterDisposition {
    NativeSurface,
    ActionPalette,
    AdministratorOnly,
    PresentationAlias,
    CompatibilityOnly,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CapabilityAvailability {
    pub available: bool,
    pub confirmation: ConfirmationPolicy,
    pub description: String,
    pub disposition: AdapterDisposition,
    #[serde(rename = "inputShape")]
    pub input_shape: String,
    pub label: String,
    #[serde(rename = "mutatesState")]
    pub mutates_state: bool,
    #[serde(rename = "operationId")]
    pub operation_id: String,
    #[serde(rename = "paletteEntry")]
    pub palette_entry: bool,
    pub scope: AuthorityScope,
    pub surface: Option<String>,
    #[serde(rename = "unavailableReason")]
    pub unavailable_reason: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CapabilityContextFlags {
    pub administrator: bool,
    pub agent: bool,
    #[serde(rename = "agentOwner")]
    pub agent_owner: bool,
    #[serde(rename = "channelOwner")]
    pub channel_owner: bool,
    pub conversation: bool,
    pub workspace: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CapabilitySnapshot {
    pub capabilities: Vec<CapabilityAvailability>,
    pub context: CapabilityContextFlags,
}

#[derive(Debug, Clone)]
pub struct CapabilityDefinition {
    pub operation_id: &'static str,
    pub label: &'static str,
    pub description: &'static str,
    pub canonical_service: &'static str,
    pub scope: AuthorityScope,
    pub confirmation: ConfirmationPolicy,
    pub mutates_state: bool,
    pub disposition: AdapterDisposition,
    pub palette_entry: bool,
    pub input_shape: &'static str,
    pub surface: Option<&'static str>,
    pub telegram_command: Option<&'static str>,
}

pub const CANONICAL_SERVICE_BOUNDARIES: &[&str] = &[
    "session_help",
    "conversation_reset",
    "run_cancellation",
    "model_catalogue",
    "runtime_settings",
    "runtime_backends",
    "workspace_selection",
    "workspace_registry",
    "workspace_configuration",
    "scheduled_jobs",
    "memory_projects",
    "memory_explorer",
    "voice_settings",
    "github_settings",
    "notification_preferences",
    "channel_notifications",
    "preference_documents",
    "principal_policy",
    "review_jobs",
    "webhook_diagnostics",
    "channel_lifecycle",
    "channel_members",
    "agent_definitions",
    "agent_enablement",
    "agent_provisioning",
    "standing_participation",
    "human_profiles",
    "human_notifications",
];

pub const CAPABILITY_REGISTRY: &[CapabilityDefinition] = &[
    CapabilityDefinition {
        operation_id: "conversation.new",
        label: "Start Fresh Session",
        description: "Reset the active agent provider session so the next turn starts cleanly.",
        canonical_service: "conversation_reset",
        scope: AuthorityScope::Conversation,
        confirmation: ConfirmationPolicy::Required,
        mutates_state: true,
        disposition: AdapterDisposition::ActionPalette,
        palette_entry: true,
        input_shape: "none",
        surface: Some("conversation"),
        telegram_command: Some("/new"),
    },
    CapabilityDefinition {
        operation_id: "run.cancel",
        label: "Stop Active Run",
        description: "Cancel the currently running agent turn.",
        canonical_service: "run_cancellation",
        scope: AuthorityScope::Conversation,
        confirmation: ConfirmationPolicy::None,
        mutates_state: true,
        disposition: AdapterDisposition::NativeSurface,
        palette_entry: false,
        input_shape: "none",
        surface: Some("conversation"),
        telegram_command: Some("/stop"),
    },
    CapabilityDefinition {
        operation_id: "models.list",
        label: "Browse Models",
        description: "View or refresh available models for the active runtime profile.",
        canonical_service: "model_catalogue",
        scope: AuthorityScope::Conversation,
        confirmation: ConfirmationPolicy::None,
        mutates_state: false,
        disposition: AdapterDisposition::NativeSurface,
        palette_entry: true,
        input_shape: "none",
        surface: Some("settings"),
        telegram_command: Some("/models"),
    },
    CapabilityDefinition {
        operation_id: "models.select",
        label: "Select Model",
        description: "Change the conversational model for this lane.",
        canonical_service: "runtime_settings",
        scope: AuthorityScope::Conversation,
        confirmation: ConfirmationPolicy::None,
        mutates_state: true,
        disposition: AdapterDisposition::NativeSurface,
        palette_entry: true,
        input_shape: "string",
        surface: Some("settings"),
        telegram_command: Some("/model"),
    },
    CapabilityDefinition {
        operation_id: "backends.list",
        label: "List Backends",
        description: "Inspect configured backends and providers for this runtime.",
        canonical_service: "runtime_backends",
        scope: AuthorityScope::Principal,
        confirmation: ConfirmationPolicy::None,
        mutates_state: false,
        disposition: AdapterDisposition::NativeSurface,
        palette_entry: false,
        input_shape: "none",
        surface: Some("settings"),
        telegram_command: Some("/backends"),
    },
    CapabilityDefinition {
        operation_id: "backends.select",
        label: "Switch Backend",
        description: "Select a different configured backend/provider option.",
        canonical_service: "runtime_settings",
        scope: AuthorityScope::Conversation,
        confirmation: ConfirmationPolicy::Required,
        mutates_state: true,
        disposition: AdapterDisposition::NativeSurface,
        palette_entry: true,
        input_shape: "string",
        surface: Some("settings"),
        telegram_command: Some("/backend"),
    },
    CapabilityDefinition {
        operation_id: "settings.inspect",
        label: "Runtime Settings",
        description: "Inspect or update runtime timeout, model, or backend settings.",
        canonical_service: "runtime_settings",
        scope: AuthorityScope::Conversation,
        confirmation: ConfirmationPolicy::ContextDependent,
        mutates_state: true,
        disposition: AdapterDisposition::NativeSurface,
        palette_entry: true,
        input_shape: "object",
        surface: Some("settings"),
        telegram_command: Some("/settings"),
    },
    CapabilityDefinition {
        operation_id: "workspace.select",
        label: "Switch Workspace",
        description: "Select an authorized local project workspace for this lane.",
        canonical_service: "workspace_selection",
        scope: AuthorityScope::Conversation,
        confirmation: ConfirmationPolicy::None,
        mutates_state: true,
        disposition: AdapterDisposition::NativeSurface,
        palette_entry: true,
        input_shape: "path",
        surface: Some("workspaces"),
        telegram_command: Some("/workspace"),
    },
    CapabilityDefinition {
        operation_id: "workspace.create",
        label: "Create Workspace",
        description: "Create a new directory inside the authorized workspace base.",
        canonical_service: "workspace_registry",
        scope: AuthorityScope::Conversation,
        confirmation: ConfirmationPolicy::None,
        mutates_state: true,
        disposition: AdapterDisposition::NativeSurface,
        palette_entry: true,
        input_shape: "string",
        surface: Some("workspaces"),
        telegram_command: Some("/workspace new"),
    },
    CapabilityDefinition {
        operation_id: "workspace.config",
        label: "Workspace Config",
        description: "Update per-workspace model, timeout, prompt, or environment variables.",
        canonical_service: "workspace_configuration",
        scope: AuthorityScope::Conversation,
        confirmation: ConfirmationPolicy::ContextDependent,
        mutates_state: true,
        disposition: AdapterDisposition::NativeSurface,
        palette_entry: false,
        input_shape: "object",
        surface: Some("workspaces"),
        telegram_command: Some("/workspace config"),
    },
    CapabilityDefinition {
        operation_id: "jobs.manage",
        label: "Scheduled Jobs",
        description: "View or cancel scheduled reminders, jobs, and condition monitors.",
        canonical_service: "scheduled_jobs",
        scope: AuthorityScope::Principal,
        confirmation: ConfirmationPolicy::ContextDependent,
        mutates_state: true,
        disposition: AdapterDisposition::NativeSurface,
        palette_entry: true,
        input_shape: "none",
        surface: Some("jobs"),
        telegram_command: Some("/job"),
    },
    CapabilityDefinition {
        operation_id: "memory.explore",
        label: "Memory Explorer",
        description: "Search, browse, and curate persistent semantic memories.",
        canonical_service: "memory_explorer",
        scope: AuthorityScope::Principal,
        confirmation: ConfirmationPolicy::ContextDependent,
        mutates_state: true,
        disposition: AdapterDisposition::NativeSurface,
        palette_entry: true,
        input_shape: "none",
        surface: Some("memory"),
        telegram_command: Some("/memory"),
    },
    CapabilityDefinition {
        operation_id: "memory_projects.manage",
        label: "Memory Projects",
        description: "Register or unregister workspace memory projects.",
        canonical_service: "memory_projects",
        scope: AuthorityScope::Principal,
        confirmation: ConfirmationPolicy::ContextDependent,
        mutates_state: true,
        disposition: AdapterDisposition::NativeSurface,
        palette_entry: false,
        input_shape: "object",
        surface: Some("workspaces"),
        telegram_command: Some("/project"),
    },
    CapabilityDefinition {
        operation_id: "github.settings",
        label: "GitHub Settings",
        description: "Configure repository subscriptions, PR reviews, issue triage, and tokens.",
        canonical_service: "github_settings",
        scope: AuthorityScope::Principal,
        confirmation: ConfirmationPolicy::ContextDependent,
        mutates_state: true,
        disposition: AdapterDisposition::NativeSurface,
        palette_entry: true,
        input_shape: "object",
        surface: Some("settings"),
        telegram_command: Some("/github"),
    },
    CapabilityDefinition {
        operation_id: "reviews.manage",
        label: "PR Reviews",
        description: "Trigger, monitor, cancel, or inspect manual pull request reviews.",
        canonical_service: "review_jobs",
        scope: AuthorityScope::Principal,
        confirmation: ConfirmationPolicy::None,
        mutates_state: true,
        disposition: AdapterDisposition::NativeSurface,
        palette_entry: true,
        input_shape: "object",
        surface: Some("reviews"),
        telegram_command: Some("/review"),
    },
    CapabilityDefinition {
        operation_id: "notifications.preferences",
        label: "Notification Preferences",
        description: "Configure routing, DND schedules, and channel notification levels.",
        canonical_service: "notification_preferences",
        scope: AuthorityScope::Principal,
        confirmation: ConfirmationPolicy::None,
        mutates_state: true,
        disposition: AdapterDisposition::NativeSurface,
        palette_entry: false,
        input_shape: "object",
        surface: Some("settings"),
        telegram_command: Some("/notifications"),
    },
    CapabilityDefinition {
        operation_id: "preferences.edit",
        label: "Personal Preferences",
        description: "View, edit, or restore your PREFERENCES.md document.",
        canonical_service: "preference_documents",
        scope: AuthorityScope::Principal,
        confirmation: ConfirmationPolicy::None,
        mutates_state: true,
        disposition: AdapterDisposition::NativeSurface,
        palette_entry: true,
        input_shape: "string",
        surface: Some("settings"),
        telegram_command: Some("/preferences"),
    },
    CapabilityDefinition {
        operation_id: "principal_policy.edit",
        label: "Principal Instructions",
        description: "View or edit your AGENTS.md principal instruction file.",
        canonical_service: "principal_policy",
        scope: AuthorityScope::Principal,
        confirmation: ConfirmationPolicy::None,
        mutates_state: true,
        disposition: AdapterDisposition::NativeSurface,
        palette_entry: false,
        input_shape: "string",
        surface: Some("settings"),
        telegram_command: None,
    },
    CapabilityDefinition {
        operation_id: "voice.settings",
        label: "Voice & TTS",
        description: "Select TTS voice mode or active Piper voice.",
        canonical_service: "voice_settings",
        scope: AuthorityScope::Principal,
        confirmation: ConfirmationPolicy::None,
        mutates_state: true,
        disposition: AdapterDisposition::NativeSurface,
        palette_entry: false,
        input_shape: "string",
        surface: Some("settings"),
        telegram_command: Some("/voice"),
    },
    CapabilityDefinition {
        operation_id: "webhooks.diagnostics",
        label: "Webhook Diagnostics",
        description: "Inspect listener health, endpoints, and recent delivery status.",
        canonical_service: "webhook_diagnostics",
        scope: AuthorityScope::Administrator,
        confirmation: ConfirmationPolicy::None,
        mutates_state: false,
        disposition: AdapterDisposition::AdministratorOnly,
        palette_entry: true,
        input_shape: "none",
        surface: Some("administration"),
        telegram_command: Some("/webhooks"),
    },
    CapabilityDefinition {
        operation_id: "agents.manage",
        label: "Agent Definitions",
        description: "Create, revise, activate, enable, or archive reusable Workshop agents.",
        canonical_service: "agent_definitions",
        scope: AuthorityScope::Principal,
        confirmation: ConfirmationPolicy::ContextDependent,
        mutates_state: true,
        disposition: AdapterDisposition::NativeSurface,
        palette_entry: true,
        input_shape: "object",
        surface: Some("agents"),
        telegram_command: None,
    },
    CapabilityDefinition {
        operation_id: "channels.manage",
        label: "Channel Management",
        description: "Create, archive, restore, and manage group channel members and agents.",
        canonical_service: "channel_lifecycle",
        scope: AuthorityScope::ChannelOwner,
        confirmation: ConfirmationPolicy::ContextDependent,
        mutates_state: true,
        disposition: AdapterDisposition::NativeSurface,
        palette_entry: false,
        input_shape: "object",
        surface: Some("channel"),
        telegram_command: None,
    },
    CapabilityDefinition {
        operation_id: "standing_participation.manage",
        label: "Standing Participation",
        description: "Toggle channel standing participation policy or resume paused observations.",
        canonical_service: "standing_participation",
        scope: AuthorityScope::ChannelOwner,
        confirmation: ConfirmationPolicy::None,
        mutates_state: true,
        disposition: AdapterDisposition::NativeSurface,
        palette_entry: false,
        input_shape: "object",
        surface: Some("channel"),
        telegram_command: None,
    },
    CapabilityDefinition {
        operation_id: "profile.manage",
        label: "Profile & Avatar",
        description: "Update your Workshop display name and avatar.",
        canonical_service: "human_profiles",
        scope: AuthorityScope::Principal,
        confirmation: ConfirmationPolicy::None,
        mutates_state: true,
        disposition: AdapterDisposition::NativeSurface,
        palette_entry: false,
        input_shape: "object",
        surface: Some("settings"),
        telegram_command: None,
    },
];

pub fn validate_capability_registry() -> Result<(), String> {
    let valid_services: BTreeSet<&str> = CANONICAL_SERVICE_BOUNDARIES.iter().copied().collect();
    let mut seen_ids = BTreeSet::new();
    for cap in CAPABILITY_REGISTRY {
        if !seen_ids.insert(cap.operation_id) {
            return Err(format!("duplicate capability id {}", cap.operation_id));
        }
        if !valid_services.contains(cap.canonical_service) {
            return Err(format!(
                "capability {} references unknown service {}",
                cap.operation_id, cap.canonical_service
            ));
        }
    }
    Ok(())
}

pub fn capability_availability(ctx: &CapabilityContextFlags) -> CapabilitySnapshot {
    let capabilities = CAPABILITY_REGISTRY
        .iter()
        .map(|cap| {
            let (available, reason) = match cap.scope {
                AuthorityScope::Public | AuthorityScope::Principal => (true, None),
                AuthorityScope::Conversation | AuthorityScope::PrincipalAgent => {
                    if ctx.conversation && ctx.agent {
                        (true, None)
                    } else {
                        (
                            false,
                            Some("Select a conversation with an active agent.".to_string()),
                        )
                    }
                }
                AuthorityScope::AgentOwner => {
                    if ctx.agent_owner {
                        (true, None)
                    } else {
                        (
                            false,
                            Some("Only the agent owner can perform this action.".to_string()),
                        )
                    }
                }
                AuthorityScope::ChannelMember => {
                    if ctx.conversation {
                        (true, None)
                    } else {
                        (false, Some("Select a channel first.".to_string()))
                    }
                }
                AuthorityScope::ChannelOwner => {
                    if ctx.channel_owner {
                        (true, None)
                    } else {
                        (
                            false,
                            Some("Only a channel owner can perform this action.".to_string()),
                        )
                    }
                }
                AuthorityScope::Administrator => {
                    if ctx.administrator {
                        (true, None)
                    } else {
                        (
                            false,
                            Some("Administrator privileges required.".to_string()),
                        )
                    }
                }
            };
            CapabilityAvailability {
                available,
                confirmation: cap.confirmation,
                description: cap.description.to_string(),
                disposition: cap.disposition,
                input_shape: cap.input_shape.to_string(),
                label: cap.label.to_string(),
                mutates_state: cap.mutates_state,
                operation_id: cap.operation_id.to_string(),
                palette_entry: cap.palette_entry,
                scope: cap.scope,
                surface: cap.surface.map(str::to_string),
                unavailable_reason: reason,
            }
        })
        .collect();
    CapabilitySnapshot {
        capabilities,
        context: ctx.clone(),
    }
}

pub fn render_telegram_help() -> String {
    let mut lines = vec!["Spear Commands:".to_string(), String::new()];
    for cap in CAPABILITY_REGISTRY {
        if let Some(cmd) = cap.telegram_command {
            lines.push(format!("{cmd} — {}", cap.description));
        }
    }
    lines.push("/stats — Show active runtime & session stats.".to_string());
    lines.push("/help — Show this help message.".to_string());
    lines.join("\n")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn registry_is_valid_and_has_24_entries() {
        assert_eq!(CAPABILITY_REGISTRY.len(), 24);
        validate_capability_registry().unwrap();
    }
}
