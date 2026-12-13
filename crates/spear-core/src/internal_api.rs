//! Process-local authentication, scopes, and typed contracts for Spear's internal HTTP API.

use crate::domain::{AgentId, ChannelId, PrincipalId, RuntimeProfileId};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use subtle::ConstantTimeEq;
use thiserror::Error;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum InternalAPIScope {
    #[serde(rename = "jobs:read")]
    JobsRead,
    #[serde(rename = "jobs:write")]
    JobsWrite,
    #[serde(rename = "services:call")]
    ServicesCall,
    #[serde(rename = "messages:send")]
    MessagesSend,
    #[serde(rename = "files:send")]
    FilesSend,
    #[serde(rename = "memory:read")]
    MemoryRead,
    #[serde(rename = "memory:add")]
    MemoryAdd,
    #[serde(rename = "memory:delete-all")]
    MemoryDeleteAll,
    #[serde(rename = "collaboration:invoke")]
    CollaborationInvoke,
}

impl InternalAPIScope {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::JobsRead => "jobs:read",
            Self::JobsWrite => "jobs:write",
            Self::ServicesCall => "services:call",
            Self::MessagesSend => "messages:send",
            Self::FilesSend => "files:send",
            Self::MemoryRead => "memory:read",
            Self::MemoryAdd => "memory:add",
            Self::MemoryDeleteAll => "memory:delete-all",
            Self::CollaborationInvoke => "collaboration:invoke",
        }
    }
}

pub const PERSISTENT_AGENT_BASE_SCOPES: &[InternalAPIScope] = &[
    InternalAPIScope::JobsRead,
    InternalAPIScope::JobsWrite,
    InternalAPIScope::MessagesSend,
    InternalAPIScope::FilesSend,
    InternalAPIScope::MemoryRead,
    InternalAPIScope::MemoryAdd,
    InternalAPIScope::CollaborationInvoke,
];

pub const NOTIFICATION_SCOPES: &[InternalAPIScope] = &[InternalAPIScope::MessagesSend];

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct InternalAPIExecutionContext {
    pub principal_id: PrincipalId,
    pub channel_id: ChannelId,
    pub agent_id: AgentId,
    pub runtime_profile_id: RuntimeProfileId,
    pub private_context: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct InternalAPIPrincipal {
    pub principal_id: Option<PrincipalId>,
    pub channel_id: ChannelId,
    pub agent_id: AgentId,
    pub runtime_profile_id: RuntimeProfileId,
    pub scopes: BTreeSet<InternalAPIScope>,
    pub private_context: bool,
    pub requesting_principal_bound: bool,
    pub allowed_services: BTreeSet<String>,
}

impl InternalAPIPrincipal {
    pub fn allows(&self, scope: InternalAPIScope) -> bool {
        self.scopes.contains(&scope)
    }

    pub fn allows_service(&self, service_name: &str) -> bool {
        self.allows(InternalAPIScope::ServicesCall) && self.allowed_services.contains(service_name)
    }
}

#[derive(Debug, Error)]
#[error("{0}")]
pub struct InternalAPIAuthError(pub String);

#[derive(Debug, Default)]
pub struct InternalAPIAuth {
    principals_by_credential: HashMap<String, InternalAPIPrincipal>,
    credentials_by_principal: HashMap<InternalAPIPrincipal, String>,
    allowed_services_by_profile: BTreeMap<RuntimeProfileId, BTreeSet<String>>,
}

impl InternalAPIAuth {
    pub fn new(allowed_services_by_profile: BTreeMap<RuntimeProfileId, BTreeSet<String>>) -> Self {
        let cleaned = allowed_services_by_profile
            .into_iter()
            .map(|(k, v)| (k, v.into_iter().filter(|s| !s.is_empty()).collect()))
            .collect();
        Self {
            principals_by_credential: HashMap::new(),
            credentials_by_principal: HashMap::new(),
            allowed_services_by_profile: cleaned,
        }
    }

    pub fn for_execution_contexts(
        contexts: &[InternalAPIExecutionContext],
        allowed_services_by_profile: BTreeMap<RuntimeProfileId, BTreeSet<String>>,
    ) -> Self {
        let mut auth = Self::new(allowed_services_by_profile);
        let mut sorted = contexts.to_vec();
        sorted.sort_by(|a, b| a.runtime_profile_id.cmp(&b.runtime_profile_id));
        sorted.dedup();
        for ctx in &sorted {
            auth.agent_credential_for(ctx);
        }
        auth
    }

    pub fn register_fixed(
        &mut self,
        credential: impl Into<String>,
        ctx: &InternalAPIExecutionContext,
    ) -> Result<(), InternalAPIAuthError> {
        let principal = self.agent_principal(ctx);
        self.register(credential.into(), principal)
    }

    pub fn agent_credential_for(&mut self, ctx: &InternalAPIExecutionContext) -> String {
        let principal = self.agent_principal(ctx);
        self.credential_for(principal)
    }

    pub fn notification_credential_for(&mut self, ctx: &InternalAPIExecutionContext) -> String {
        let scopes: BTreeSet<InternalAPIScope> = NOTIFICATION_SCOPES.iter().copied().collect();
        let principal = InternalAPIPrincipal {
            principal_id: Some(ctx.principal_id.clone()),
            channel_id: ctx.channel_id.clone(),
            agent_id: ctx.agent_id.clone(),
            runtime_profile_id: ctx.runtime_profile_id.clone(),
            scopes,
            private_context: ctx.private_context,
            requesting_principal_bound: true,
            allowed_services: BTreeSet::new(),
        };
        self.credential_for(principal)
    }

    pub fn revoke_agent_context(&mut self, ctx: &InternalAPIExecutionContext) {
        let principal = self.agent_principal(ctx);
        if let Some(cred) = self.credentials_by_principal.remove(&principal) {
            self.principals_by_credential.remove(&cred);
        }
    }

    pub fn authenticate(&self, credential: &str) -> Option<InternalAPIPrincipal> {
        if credential.is_empty() {
            return None;
        }
        let mut matched: Option<InternalAPIPrincipal> = None;
        for (expected, principal) in &self.principals_by_credential {
            let eq = expected.len() == credential.len()
                && bool::from(expected.as_bytes().ct_eq(credential.as_bytes()));
            if eq {
                matched = Some(principal.clone());
            }
        }
        matched
    }

    pub fn principal_for_agent_context(
        &self,
        ctx: &InternalAPIExecutionContext,
    ) -> InternalAPIPrincipal {
        self.agent_principal(ctx)
    }

    fn agent_principal(&self, ctx: &InternalAPIExecutionContext) -> InternalAPIPrincipal {
        let allowed_services = self
            .allowed_services_by_profile
            .get(&ctx.runtime_profile_id)
            .cloned()
            .unwrap_or_default();
        let mut scopes: BTreeSet<InternalAPIScope> = if ctx.private_context {
            PERSISTENT_AGENT_BASE_SCOPES.iter().copied().collect()
        } else {
            BTreeSet::from([InternalAPIScope::CollaborationInvoke])
        };
        if !allowed_services.is_empty() {
            scopes.insert(InternalAPIScope::ServicesCall);
        }
        InternalAPIPrincipal {
            principal_id: if ctx.private_context {
                Some(ctx.principal_id.clone())
            } else {
                None
            },
            channel_id: ctx.channel_id.clone(),
            agent_id: ctx.agent_id.clone(),
            runtime_profile_id: ctx.runtime_profile_id.clone(),
            scopes,
            private_context: ctx.private_context,
            requesting_principal_bound: ctx.private_context,
            allowed_services,
        }
    }

    fn credential_for(&mut self, principal: InternalAPIPrincipal) -> String {
        if let Some(existing) = self.credentials_by_principal.get(&principal) {
            return existing.clone();
        }
        use base64::Engine;
        let mut raw = [0u8; 32];
        let credential = loop {
            rand::rng().fill_bytes(&mut raw);
            let candidate = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(raw);
            if !self.principals_by_credential.contains_key(&candidate) {
                break candidate;
            }
        };
        self.register(credential.clone(), principal)
            .expect("unique generated credential");
        credential
    }

    fn register(
        &mut self,
        credential: String,
        principal: InternalAPIPrincipal,
    ) -> Result<(), InternalAPIAuthError> {
        if credential.is_empty() {
            return Err(InternalAPIAuthError(
                "Internal API credentials must not be empty".into(),
            ));
        }
        if self.principals_by_credential.contains_key(&credential) {
            return Err(InternalAPIAuthError(
                "Internal API credentials must be unique".into(),
            ));
        }
        if self.credentials_by_principal.contains_key(&principal) {
            return Err(InternalAPIAuthError(
                "Each internal API principal must have one credential".into(),
            ));
        }
        self.principals_by_credential
            .insert(credential.clone(), principal.clone());
        self.credentials_by_principal.insert(principal, credential);
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InternalAPIOperation {
    JobCreate,
    JobList,
    JobGet,
    JobUpdate,
    JobDelete,
    ServiceCall,
    MessageSend,
    FileSend,
    MemoryAdd,
    MemorySearch,
    MemoryStats,
    MemoryDeleteAll,
    AgentDelegate,
    ContextRead,
    ReactionSet,
    CollaborationMessage,
    CollaborationArtifact,
}

impl InternalAPIOperation {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::JobCreate => "job_create",
            Self::JobList => "job_list",
            Self::JobGet => "job_get",
            Self::JobUpdate => "job_update",
            Self::JobDelete => "job_delete",
            Self::ServiceCall => "service_call",
            Self::MessageSend => "message_send",
            Self::FileSend => "file_send",
            Self::MemoryAdd => "memory_add",
            Self::MemorySearch => "memory_search",
            Self::MemoryStats => "memory_stats",
            Self::MemoryDeleteAll => "memory_delete_all",
            Self::AgentDelegate => "agent_delegate",
            Self::ContextRead => "context_read",
            Self::ReactionSet => "reaction_set",
            Self::CollaborationMessage => "collaboration_message",
            Self::CollaborationArtifact => "collaboration_artifact",
        }
    }
}

#[derive(Debug, Clone)]
pub struct InternalAPIContract {
    pub operation: InternalAPIOperation,
    pub method: &'static str,
    pub path: &'static str,
    pub scope: InternalAPIScope,
    pub required_fields: &'static [&'static str],
    pub optional_fields: &'static [&'static str],
    pub summary: &'static str,
    pub collaboration_operation: Option<&'static str>,
    pub collaboration_summaries: &'static [(&'static str, &'static str)],
}

impl InternalAPIContract {
    pub fn missing_required(
        &self,
        payload: &serde_json::Map<String, serde_json::Value>,
    ) -> Vec<&'static str> {
        self.required_fields
            .iter()
            .copied()
            .filter(|field| match payload.get(*field) {
                None => true,
                Some(serde_json::Value::Null) => true,
                Some(_) => false,
            })
            .collect()
    }

    pub fn accepts_field(&self, field: &str) -> bool {
        self.required_fields.contains(&field) || self.optional_fields.contains(&field)
    }

    pub fn render(
        &self,
        webhook_port: u16,
        collaboration_operations: Option<&BTreeSet<String>>,
    ) -> String {
        let mut fields = Vec::new();
        if !self.required_fields.is_empty() {
            fields.push(format!(
                "required JSON: {}",
                self.required_fields.join(", ")
            ));
        }
        if !self.optional_fields.is_empty() {
            fields.push(format!(
                "optional JSON: {}",
                self.optional_fields.join(", ")
            ));
        }
        let suffix = if fields.is_empty() {
            String::new()
        } else {
            format!("; {}", fields.join("; "))
        };
        let summary = if !self.collaboration_summaries.is_empty() {
            if let Some(ops) = collaboration_operations {
                self.collaboration_summaries
                    .iter()
                    .filter(|(op, _)| ops.contains(*op))
                    .map(|(_, s)| *s)
                    .collect::<Vec<_>>()
                    .join(" ")
            } else {
                self.summary.to_string()
            }
        } else {
            self.summary.to_string()
        };
        format!(
            "- {}: {} http://localhost:{}{}{}. {}",
            self.operation.as_str(),
            self.method,
            webhook_port,
            self.path,
            suffix,
            summary
        )
        .trim()
        .to_string()
    }
}

pub const INTERNAL_API_CONTRACTS: &[InternalAPIContract] = &[
    InternalAPIContract {
        operation: InternalAPIOperation::JobCreate,
        method: "POST",
        path: "/api/schedule",
        scope: InternalAPIScope::JobsWrite,
        required_fields: &["name", "prompt", "schedule_type", "schedule_data"],
        optional_fields: &["job_type", "auto_remove", "notify_on_check"],
        summary: "Times in schedule_data are UTC; schedule_type is once, daily, or interval.",
        collaboration_operation: None,
        collaboration_summaries: &[],
    },
    InternalAPIContract {
        operation: InternalAPIOperation::JobList,
        method: "GET",
        path: "/api/jobs",
        scope: InternalAPIScope::JobsRead,
        required_fields: &[],
        optional_fields: &[],
        summary: "List active jobs in this credential-bound lane.",
        collaboration_operation: None,
        collaboration_summaries: &[],
    },
    InternalAPIContract {
        operation: InternalAPIOperation::JobGet,
        method: "GET",
        path: "/api/jobs/{id}",
        scope: InternalAPIScope::JobsRead,
        required_fields: &[],
        optional_fields: &[],
        summary: "Read one active job by its returned numeric ID.",
        collaboration_operation: None,
        collaboration_summaries: &[],
    },
    InternalAPIContract {
        operation: InternalAPIOperation::JobUpdate,
        method: "PATCH",
        path: "/api/jobs/{id}",
        scope: InternalAPIScope::JobsWrite,
        required_fields: &[],
        optional_fields: &[
            "name",
            "prompt",
            "schedule_type",
            "schedule_data",
            "auto_remove",
            "notify_on_check",
        ],
        summary: "Update only the supplied fields.",
        collaboration_operation: None,
        collaboration_summaries: &[],
    },
    InternalAPIContract {
        operation: InternalAPIOperation::JobDelete,
        method: "DELETE",
        path: "/api/jobs/{id}",
        scope: InternalAPIScope::JobsWrite,
        required_fields: &[],
        optional_fields: &[],
        summary: "Delete one active job by its returned numeric ID.",
        collaboration_operation: None,
        collaboration_summaries: &[],
    },
    InternalAPIContract {
        operation: InternalAPIOperation::ServiceCall,
        method: "POST",
        path: "/api/services/{name}",
        scope: InternalAPIScope::ServicesCall,
        required_fields: &[],
        optional_fields: &["body", "params", "path_suffix"],
        summary: "Only service names listed below are authorized.",
        collaboration_operation: None,
        collaboration_summaries: &[],
    },
    InternalAPIContract {
        operation: InternalAPIOperation::MessageSend,
        method: "POST",
        path: "/api/send-message",
        scope: InternalAPIScope::MessagesSend,
        required_fields: &["text"],
        optional_fields: &["idempotency_key"],
        summary: "Record a proactive message canonically before optional adapter delivery.",
        collaboration_operation: None,
        collaboration_summaries: &[],
    },
    InternalAPIContract {
        operation: InternalAPIOperation::FileSend,
        method: "POST",
        path: "/api/send-file",
        scope: InternalAPIScope::FilesSend,
        required_fields: &["path"],
        optional_fields: &["caption", "idempotency_key"],
        summary: "Publish an allowed workspace, incoming, or private-outbox file canonically.",
        collaboration_operation: None,
        collaboration_summaries: &[],
    },
    InternalAPIContract {
        operation: InternalAPIOperation::MemoryAdd,
        method: "POST",
        path: "/api/memory/add",
        scope: InternalAPIScope::MemoryAdd,
        required_fields: &["content"],
        optional_fields: &["memory_type", "tags", "metadata"],
        summary: "Store one explicit fact with server-owned principal and project provenance.",
        collaboration_operation: None,
        collaboration_summaries: &[],
    },
    InternalAPIContract {
        operation: InternalAPIOperation::MemorySearch,
        method: "POST",
        path: "/api/memory/search",
        scope: InternalAPIScope::MemoryRead,
        required_fields: &["query"],
        optional_fields: &["limit"],
        summary: "Search only memory visible to the credential-bound principal and workspace.",
        collaboration_operation: None,
        collaboration_summaries: &[],
    },
    InternalAPIContract {
        operation: InternalAPIOperation::MemoryStats,
        method: "GET",
        path: "/api/memory/stats",
        scope: InternalAPIScope::MemoryRead,
        required_fields: &[],
        optional_fields: &[],
        summary: "Return memory statistics; null confidence values mean no extracted facts.",
        collaboration_operation: None,
        collaboration_summaries: &[],
    },
    InternalAPIContract {
        operation: InternalAPIOperation::MemoryDeleteAll,
        method: "DELETE",
        path: "/api/memory/all",
        scope: InternalAPIScope::MemoryDeleteAll,
        required_fields: &["confirm"],
        optional_fields: &[],
        summary: "Destructive operator-only memory deletion.",
        collaboration_operation: None,
        collaboration_summaries: &[],
    },
    InternalAPIContract {
        operation: InternalAPIOperation::AgentDelegate,
        method: "POST",
        path: "/api/agent-delegations",
        scope: InternalAPIScope::CollaborationInvoke,
        required_fields: &["target_handle", "task", "idempotency_key"],
        optional_fields: &["context"],
        summary: "Delegate once to an attached agent and await its bounded terminal result.",
        collaboration_operation: Some("agent_delegation"),
        collaboration_summaries: &[],
    },
    InternalAPIContract {
        operation: InternalAPIOperation::ContextRead,
        method: "POST",
        path: "/api/collaboration/context",
        scope: InternalAPIScope::CollaborationInvoke,
        required_fields: &["idempotency_key"],
        optional_fields: &["cursor", "limit"],
        summary: "Read the active attempt's bounded immutable conversation snapshot.",
        collaboration_operation: Some("context_read"),
        collaboration_summaries: &[],
    },
    InternalAPIContract {
        operation: InternalAPIOperation::ReactionSet,
        method: "POST",
        path: "/api/collaboration/reactions",
        scope: InternalAPIScope::CollaborationInvoke,
        required_fields: &["message_id", "reaction", "active", "idempotency_key"],
        optional_fields: &[],
        summary: "Set participation metadata; reactions never wake or delegate.",
        collaboration_operation: Some("reaction"),
        collaboration_summaries: &[],
    },
    InternalAPIContract {
        operation: InternalAPIOperation::CollaborationMessage,
        method: "POST",
        path: "/api/collaboration/messages",
        scope: InternalAPIScope::CollaborationInvoke,
        required_fields: &["operation", "body", "idempotency_key"],
        optional_fields: &[],
        summary: "Publish a bounded collaboration message inside the active channel or thread.",
        collaboration_operation: Some("progress_publish|thread_reply"),
        collaboration_summaries: &[
            (
                "progress_publish",
                "Publish a bounded progress_publish update inside the active channel or thread.",
            ),
            (
                "thread_reply",
                "Publish a bounded thread_reply inside the active thread.",
            ),
        ],
    },
    InternalAPIContract {
        operation: InternalAPIOperation::CollaborationArtifact,
        method: "POST",
        path: "/api/collaboration/artifacts",
        scope: InternalAPIScope::CollaborationInvoke,
        required_fields: &["path", "idempotency_key"],
        optional_fields: &["caption"],
        summary: "Publish an authorized workspace, incoming, or outbox file artifact into the active channel.",
        collaboration_operation: Some("artifact_publish"),
        collaboration_summaries: &[],
    },
];

pub fn contract_for(op: InternalAPIOperation) -> &'static InternalAPIContract {
    INTERNAL_API_CONTRACTS
        .iter()
        .find(|c| c.operation == op)
        .expect("all InternalAPIOperation variants present")
}

/// Identity selector keys rejected from internal API payloads so callers
/// cannot impersonate another principal/chat/channel.
pub const INTERNAL_API_IDENTITY_SELECTORS: &[&str] = &[
    "user_id",
    "chat_id",
    "principal_id",
    "channel_id",
    "agent_id",
    "runtime_profile_id",
    "os_user",
];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shared_group_process_receives_only_collaboration_invoke() {
        let ctx = InternalAPIExecutionContext {
            principal_id: PrincipalId::new(),
            channel_id: ChannelId::new(),
            agent_id: AgentId::new(),
            runtime_profile_id: RuntimeProfileId::new(),
            private_context: false,
        };
        let mut auth = InternalAPIAuth::default();
        let cred = auth.agent_credential_for(&ctx);
        let p = auth.authenticate(&cred).unwrap();
        assert!(p.principal_id.is_none());
        assert!(!p.requesting_principal_bound);
        assert!(p.allows(InternalAPIScope::CollaborationInvoke));
        assert!(!p.allows(InternalAPIScope::MemoryAdd));
    }
}
