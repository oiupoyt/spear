//! Core, transport-independent value objects for Spear Workshop.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fmt;
use std::str::FromStr;
use thiserror::Error;
use uuid::Uuid;

pub const ENVELOPE_VERSION: i64 = 1;

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum DomainError {
    #[error("Invalid {type_name}: expected {prefix}_<32 lowercase hex characters>")]
    InvalidId {
        type_name: &'static str,
        prefix: &'static str,
    },
    #[error("Unknown Workshop identifier: {0:?}")]
    UnknownIdentifier(String),
    #[error("stable_name must be non-empty")]
    EmptyStableName,
    #[error("{0}")]
    Validation(String),
}

fn is_valid_id_body(body: &str) -> bool {
    body.len() == 32 && body.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Trait implemented by every strongly-typed Workshop opaque identifier.
pub trait OpaqueId: Sized + fmt::Display + Clone + Eq + Ord + std::hash::Hash {
    const PREFIX: &'static str;
    const TYPE_NAME: &'static str;

    fn as_str(&self) -> &str;
    fn parse(value: &str) -> Result<Self, DomainError>;
    fn new_random() -> Self;

    fn derived(namespace: &str, stable_name: &str) -> Result<Self, DomainError> {
        if stable_name.is_empty() {
            return Err(DomainError::EmptyStableName);
        }
        let (_, hex_part) = namespace
            .split_once('_')
            .ok_or(DomainError::EmptyStableName)?;
        let ns_uuid = Uuid::parse_str(hex_part)
            .map_err(|_| DomainError::Validation("invalid namespace UUID".into()))?;
        let name = format!("{}:{}", Self::PREFIX, stable_name);
        let derived_uuid = Uuid::new_v5(&ns_uuid, name.as_bytes());
        Self::parse(&format!("{}_{}", Self::PREFIX, derived_uuid.simple()))
    }
}

macro_rules! define_opaque_id {
    ($name:ident, $prefix:literal) => {
        #[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
        #[serde(try_from = "String", into = "String")]
        pub struct $name(String);

        impl $name {
            pub const PREFIX: &'static str = $prefix;

            pub fn new() -> Self {
                Self::new_random()
            }

            pub fn from_derived(
                namespace: &impl OpaqueId,
                stable_name: &str,
            ) -> Result<Self, DomainError> {
                <Self as OpaqueId>::derived(namespace.as_str(), stable_name)
            }
        }

        impl Default for $name {
            fn default() -> Self {
                Self::new()
            }
        }

        impl OpaqueId for $name {
            const PREFIX: &'static str = $prefix;
            const TYPE_NAME: &'static str = stringify!($name);

            fn as_str(&self) -> &str {
                &self.0
            }

            fn parse(value: &str) -> Result<Self, DomainError> {
                let Some(body) = value.strip_prefix(concat!($prefix, "_")) else {
                    return Err(DomainError::InvalidId {
                        type_name: Self::TYPE_NAME,
                        prefix: Self::PREFIX,
                    });
                };
                if !is_valid_id_body(body) {
                    return Err(DomainError::InvalidId {
                        type_name: Self::TYPE_NAME,
                        prefix: Self::PREFIX,
                    });
                }
                Ok(Self(value.to_string()))
            }

            fn new_random() -> Self {
                Self(format!("{}_{}", $prefix, Uuid::new_v4().simple()))
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(&self.0)
            }
        }

        impl FromStr for $name {
            type Err = DomainError;
            fn from_str(s: &str) -> Result<Self, Self::Err> {
                Self::parse(s)
            }
        }

        impl TryFrom<String> for $name {
            type Error = DomainError;
            fn try_from(value: String) -> Result<Self, Self::Error> {
                Self::parse(&value)
            }
        }

        impl From<$name> for String {
            fn from(value: $name) -> Self {
                value.0
            }
        }

        impl AsRef<str> for $name {
            fn as_ref(&self) -> &str {
                &self.0
            }
        }
    };
}

define_opaque_id!(WorkshopId, "wsp");
define_opaque_id!(PrincipalId, "prn");
define_opaque_id!(DeviceId, "dev");
define_opaque_id!(ClientSessionId, "cse");
define_opaque_id!(EnrollmentGrantId, "enr");
define_opaque_id!(ExternalIdentityId, "xid");
define_opaque_id!(WorkshopMembershipId, "wmb");
define_opaque_id!(ChannelId, "chn");
define_opaque_id!(ChannelMembershipId, "chm");
define_opaque_id!(ChannelBindingId, "cbd");
define_opaque_id!(AgentId, "agt");
define_opaque_id!(AgentDefinitionId, "adf");
define_opaque_id!(AgentDefinitionRevisionId, "adr");
define_opaque_id!(AgentEnablementId, "aen");
define_opaque_id!(AgentProvisioningId, "apv");
define_opaque_id!(RuntimeProfileId, "rtp");
define_opaque_id!(ChannelAgentId, "cag");
define_opaque_id!(RuntimeAssignmentId, "rta");
define_opaque_id!(MessageId, "msg");
define_opaque_id!(MemoryClaimId, "mcl");
define_opaque_id!(MemoryRevisionId, "mrv");
define_opaque_id!(MemoryEpisodeId, "mep");
define_opaque_id!(HumanNotificationId, "ntf");
define_opaque_id!(ChannelReadPositionId, "crp");
define_opaque_id!(ThreadReadPositionId, "trp");
define_opaque_id!(ArtifactId, "art");
define_opaque_id!(DeliveryId, "dlv");
define_opaque_id!(DeliveryAttemptId, "dla");
define_opaque_id!(DeliveryAuthorityEpochId, "dae");
define_opaque_id!(RunId, "run");
define_opaque_id!(RunAttemptId, "rat");
define_opaque_id!(RunExecutionOwnerId, "reo");
define_opaque_id!(CollaborationGrantId, "cgr");
define_opaque_id!(AgentDelegationId, "dlg");
define_opaque_id!(EventId, "evt");

/// Type-erased validated Workshop opaque ID.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct AnyOpaqueId(String);

impl AnyOpaqueId {
    pub fn parse(value: &str) -> Result<Self, DomainError> {
        let Some((prefix, body)) = value.split_once('_') else {
            return Err(DomainError::UnknownIdentifier(value.to_string()));
        };
        let known = matches!(
            prefix,
            "wsp"
                | "prn"
                | "dev"
                | "cse"
                | "enr"
                | "xid"
                | "wmb"
                | "chn"
                | "chm"
                | "cbd"
                | "agt"
                | "adf"
                | "adr"
                | "aen"
                | "apv"
                | "rtp"
                | "cag"
                | "rta"
                | "msg"
                | "mcl"
                | "mrv"
                | "mep"
                | "ntf"
                | "crp"
                | "trp"
                | "art"
                | "dlv"
                | "dla"
                | "dae"
                | "run"
                | "rat"
                | "reo"
                | "cgr"
                | "dlg"
                | "evt"
        );
        if !known || !is_valid_id_body(body) {
            return Err(DomainError::UnknownIdentifier(value.to_string()));
        }
        Ok(Self(value.to_string()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for AnyOpaqueId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl TryFrom<String> for AnyOpaqueId {
    type Error = DomainError;
    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::parse(&value)
    }
}

impl From<AnyOpaqueId> for String {
    fn from(value: AnyOpaqueId) -> Self {
        value.0
    }
}

impl<T: OpaqueId> From<&T> for AnyOpaqueId {
    fn from(value: &T) -> Self {
        Self(value.as_str().to_string())
    }
}

/// The backend-neutral canonical fact vocabulary supported by Workshop.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum WorkshopEventType {
    #[serde(rename = "workshop.created")]
    WorkshopCreated,
    #[serde(rename = "workshop.member_added")]
    WorkshopMemberAdded,
    #[serde(rename = "principal.created")]
    PrincipalCreated,
    #[serde(rename = "principal.handle_assigned")]
    PrincipalHandleAssigned,
    #[serde(rename = "principal.display_name_changed")]
    PrincipalDisplayNameChanged,
    #[serde(rename = "principal.avatar_changed")]
    PrincipalAvatarChanged,
    #[serde(rename = "external_identity.bound")]
    ExternalIdentityBound,
    #[serde(rename = "channel.created")]
    ChannelCreated,
    #[serde(rename = "channel.archived")]
    ChannelArchived,
    #[serde(rename = "channel.restored")]
    ChannelRestored,
    #[serde(rename = "principal_direct_message.archived")]
    PrincipalDirectMessageArchived,
    #[serde(rename = "principal_direct_message.restored")]
    PrincipalDirectMessageRestored,
    #[serde(rename = "channel.member_added")]
    ChannelMemberAdded,
    #[serde(rename = "channel.member_removed")]
    ChannelMemberRemoved,
    #[serde(rename = "transport.channel_bound")]
    TransportChannelBound,
    #[serde(rename = "agent.created")]
    AgentCreated,
    #[serde(rename = "agent_definition.created")]
    AgentDefinitionCreated,
    #[serde(rename = "agent_definition.revision_added")]
    AgentDefinitionRevisionAdded,
    #[serde(rename = "agent_definition.revision_activated")]
    AgentDefinitionRevisionActivated,
    #[serde(rename = "agent_definition.collaboration_policy_set")]
    AgentDefinitionCollaborationPolicySet,
    #[serde(rename = "agent_definition.archived")]
    AgentDefinitionArchived,
    #[serde(rename = "agent_definition.authority_assigned")]
    AgentDefinitionAuthorityAssigned,
    #[serde(rename = "principal_agent.enabled")]
    PrincipalAgentEnabled,
    #[serde(rename = "principal_agent.disabled")]
    PrincipalAgentDisabled,
    #[serde(rename = "principal_agent.runtime_changed")]
    PrincipalAgentRuntimeChanged,
    #[serde(rename = "principal_agent.conversation_started")]
    PrincipalAgentConversationStarted,
    #[serde(rename = "channel.agent_attached")]
    ChannelAgentAttached,
    #[serde(rename = "channel.agent_detached")]
    ChannelAgentDetached,
    #[serde(rename = "channel.agent_dismissed")]
    ChannelAgentDismissed,
    #[serde(rename = "channel.standing_participation_policy_set")]
    ChannelStandingParticipationPolicySet,
    #[serde(rename = "channel.agent_standing_started")]
    ChannelAgentStandingStarted,
    #[serde(rename = "channel.agent_standing_ended")]
    ChannelAgentStandingEnded,
    #[serde(rename = "channel.agent_standing_observation_resumed")]
    ChannelAgentStandingObservationResumed,
    #[serde(rename = "runtime_profile.assigned")]
    RuntimeProfileAssigned,
    #[serde(rename = "runtime_profile.reassigned")]
    RuntimeProfileReassigned,
    #[serde(rename = "message.created")]
    MessageCreated,
    #[serde(rename = "message.reaction_added")]
    MessageReactionAdded,
    #[serde(rename = "message.reaction_removed")]
    MessageReactionRemoved,
    #[serde(rename = "human_notification.created")]
    HumanNotificationCreated,
    #[serde(rename = "human_notification.read")]
    HumanNotificationRead,
    #[serde(rename = "human_notification.unread")]
    HumanNotificationUnread,
    #[serde(rename = "channel_read_position.advanced")]
    ChannelReadPositionAdvanced,
    #[serde(rename = "thread.followed")]
    ThreadFollowed,
    #[serde(rename = "thread.unfollowed")]
    ThreadUnfollowed,
    #[serde(rename = "thread_read_position.advanced")]
    ThreadReadPositionAdvanced,
    #[serde(rename = "scheduled_job.created")]
    ScheduledJobCreated,
    #[serde(rename = "scheduled_job.updated")]
    ScheduledJobUpdated,
    #[serde(rename = "scheduled_job.cancelled")]
    ScheduledJobCancelled,
    #[serde(rename = "scheduled_job.deactivated")]
    ScheduledJobDeactivated,
    #[serde(rename = "artifact.created")]
    ArtifactCreated,
    #[serde(rename = "delivery.requested")]
    DeliveryRequested,
    #[serde(rename = "delivery.succeeded")]
    DeliverySucceeded,
    #[serde(rename = "delivery.failed")]
    DeliveryFailed,
    #[serde(rename = "run.accepted")]
    RunAccepted,
    #[serde(rename = "run.started")]
    RunStarted,
    #[serde(rename = "run.cancellation_requested")]
    RunCancellationRequested,
    #[serde(rename = "run.completed")]
    RunCompleted,
    #[serde(rename = "run.failed")]
    RunFailed,
    #[serde(rename = "run.cancelled")]
    RunCancelled,
    #[serde(rename = "run_attempt.granted")]
    RunAttemptGranted,
    #[serde(rename = "run_attempt.started")]
    RunAttemptStarted,
    #[serde(rename = "run_attempt.lease_renewed")]
    RunAttemptLeaseRenewed,
    #[serde(rename = "run_attempt.expired")]
    RunAttemptExpired,
    #[serde(rename = "run_attempt.interrupted")]
    RunAttemptInterrupted,
    #[serde(rename = "run_attempt.completed")]
    RunAttemptCompleted,
    #[serde(rename = "run_attempt.failed")]
    RunAttemptFailed,
    #[serde(rename = "run_attempt.cancelled")]
    RunAttemptCancelled,
    #[serde(rename = "run_attempt.context_manifest_recorded")]
    RunAttemptContextManifestRecorded,
    #[serde(rename = "collaboration_grant.issued")]
    CollaborationGrantIssued,
    #[serde(rename = "collaboration_grant.revoked")]
    CollaborationGrantRevoked,
    #[serde(rename = "collaboration_operation.decided")]
    CollaborationOperationDecided,
    #[serde(rename = "collaboration_reaction.recorded")]
    CollaborationReactionRecorded,
    #[serde(rename = "collaboration_publication.recorded")]
    CollaborationPublicationRecorded,
    #[serde(rename = "agent_delegation.requested")]
    AgentDelegationRequested,
    #[serde(rename = "agent_delegation.started")]
    AgentDelegationStarted,
    #[serde(rename = "agent_delegation.completed")]
    AgentDelegationCompleted,
    #[serde(rename = "agent_delegation.failed")]
    AgentDelegationFailed,
    #[serde(rename = "agent_delegation.cancelled")]
    AgentDelegationCancelled,
    #[serde(rename = "memory_fact.recorded")]
    MemoryFactRecorded,
    #[serde(rename = "memory_fact.superseded")]
    MemoryFactSuperseded,
    #[serde(rename = "memory_fact.retracted")]
    MemoryFactRetracted,
    #[serde(rename = "memory_fact.expired")]
    MemoryFactExpired,
    #[serde(rename = "memory_fact.conflict_opened")]
    MemoryFactConflictOpened,
    #[serde(rename = "memory_fact.conflict_resolved")]
    MemoryFactConflictResolved,
    #[serde(rename = "memory_fact.restored")]
    MemoryFactRestored,
    #[serde(rename = "memory_episode.recorded")]
    MemoryEpisodeRecorded,
    #[serde(rename = "memory_episode.followup_recorded")]
    MemoryEpisodeFollowupRecorded,
}

impl WorkshopEventType {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::WorkshopCreated => "workshop.created",
            Self::WorkshopMemberAdded => "workshop.member_added",
            Self::PrincipalCreated => "principal.created",
            Self::PrincipalHandleAssigned => "principal.handle_assigned",
            Self::PrincipalDisplayNameChanged => "principal.display_name_changed",
            Self::PrincipalAvatarChanged => "principal.avatar_changed",
            Self::ExternalIdentityBound => "external_identity.bound",
            Self::ChannelCreated => "channel.created",
            Self::ChannelArchived => "channel.archived",
            Self::ChannelRestored => "channel.restored",
            Self::PrincipalDirectMessageArchived => "principal_direct_message.archived",
            Self::PrincipalDirectMessageRestored => "principal_direct_message.restored",
            Self::ChannelMemberAdded => "channel.member_added",
            Self::ChannelMemberRemoved => "channel.member_removed",
            Self::TransportChannelBound => "transport.channel_bound",
            Self::AgentCreated => "agent.created",
            Self::AgentDefinitionCreated => "agent_definition.created",
            Self::AgentDefinitionRevisionAdded => "agent_definition.revision_added",
            Self::AgentDefinitionRevisionActivated => "agent_definition.revision_activated",
            Self::AgentDefinitionCollaborationPolicySet => {
                "agent_definition.collaboration_policy_set"
            }
            Self::AgentDefinitionArchived => "agent_definition.archived",
            Self::AgentDefinitionAuthorityAssigned => "agent_definition.authority_assigned",
            Self::PrincipalAgentEnabled => "principal_agent.enabled",
            Self::PrincipalAgentDisabled => "principal_agent.disabled",
            Self::PrincipalAgentRuntimeChanged => "principal_agent.runtime_changed",
            Self::PrincipalAgentConversationStarted => "principal_agent.conversation_started",
            Self::ChannelAgentAttached => "channel.agent_attached",
            Self::ChannelAgentDetached => "channel.agent_detached",
            Self::ChannelAgentDismissed => "channel.agent_dismissed",
            Self::ChannelStandingParticipationPolicySet => {
                "channel.standing_participation_policy_set"
            }
            Self::ChannelAgentStandingStarted => "channel.agent_standing_started",
            Self::ChannelAgentStandingEnded => "channel.agent_standing_ended",
            Self::ChannelAgentStandingObservationResumed => {
                "channel.agent_standing_observation_resumed"
            }
            Self::RuntimeProfileAssigned => "runtime_profile.assigned",
            Self::RuntimeProfileReassigned => "runtime_profile.reassigned",
            Self::MessageCreated => "message.created",
            Self::MessageReactionAdded => "message.reaction_added",
            Self::MessageReactionRemoved => "message.reaction_removed",
            Self::HumanNotificationCreated => "human_notification.created",
            Self::HumanNotificationRead => "human_notification.read",
            Self::HumanNotificationUnread => "human_notification.unread",
            Self::ChannelReadPositionAdvanced => "channel_read_position.advanced",
            Self::ThreadFollowed => "thread.followed",
            Self::ThreadUnfollowed => "thread.unfollowed",
            Self::ThreadReadPositionAdvanced => "thread_read_position.advanced",
            Self::ScheduledJobCreated => "scheduled_job.created",
            Self::ScheduledJobUpdated => "scheduled_job.updated",
            Self::ScheduledJobCancelled => "scheduled_job.cancelled",
            Self::ScheduledJobDeactivated => "scheduled_job.deactivated",
            Self::ArtifactCreated => "artifact.created",
            Self::DeliveryRequested => "delivery.requested",
            Self::DeliverySucceeded => "delivery.succeeded",
            Self::DeliveryFailed => "delivery.failed",
            Self::RunAccepted => "run.accepted",
            Self::RunStarted => "run.started",
            Self::RunCancellationRequested => "run.cancellation_requested",
            Self::RunCompleted => "run.completed",
            Self::RunFailed => "run.failed",
            Self::RunCancelled => "run.cancelled",
            Self::RunAttemptGranted => "run_attempt.granted",
            Self::RunAttemptStarted => "run_attempt.started",
            Self::RunAttemptLeaseRenewed => "run_attempt.lease_renewed",
            Self::RunAttemptExpired => "run_attempt.expired",
            Self::RunAttemptInterrupted => "run_attempt.interrupted",
            Self::RunAttemptCompleted => "run_attempt.completed",
            Self::RunAttemptFailed => "run_attempt.failed",
            Self::RunAttemptCancelled => "run_attempt.cancelled",
            Self::RunAttemptContextManifestRecorded => "run_attempt.context_manifest_recorded",
            Self::CollaborationGrantIssued => "collaboration_grant.issued",
            Self::CollaborationGrantRevoked => "collaboration_grant.revoked",
            Self::CollaborationOperationDecided => "collaboration_operation.decided",
            Self::CollaborationReactionRecorded => "collaboration_reaction.recorded",
            Self::CollaborationPublicationRecorded => "collaboration_publication.recorded",
            Self::AgentDelegationRequested => "agent_delegation.requested",
            Self::AgentDelegationStarted => "agent_delegation.started",
            Self::AgentDelegationCompleted => "agent_delegation.completed",
            Self::AgentDelegationFailed => "agent_delegation.failed",
            Self::AgentDelegationCancelled => "agent_delegation.cancelled",
            Self::MemoryFactRecorded => "memory_fact.recorded",
            Self::MemoryFactSuperseded => "memory_fact.superseded",
            Self::MemoryFactRetracted => "memory_fact.retracted",
            Self::MemoryFactExpired => "memory_fact.expired",
            Self::MemoryFactConflictOpened => "memory_fact.conflict_opened",
            Self::MemoryFactConflictResolved => "memory_fact.conflict_resolved",
            Self::MemoryFactRestored => "memory_fact.restored",
            Self::MemoryEpisodeRecorded => "memory_episode.recorded",
            Self::MemoryEpisodeFollowupRecorded => "memory_episode.followup_recorded",
        }
    }
}

impl fmt::Display for WorkshopEventType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MessageMention {
    pub principal_id: PrincipalId,
    pub kind: String,
    pub start: usize,
    pub length: usize,
}

impl MessageMention {
    pub fn new(
        principal_id: PrincipalId,
        kind: impl Into<String>,
        start: usize,
        length: usize,
    ) -> Result<Self, DomainError> {
        let kind = kind.into();
        if kind != "human" && kind != "agent" {
            return Err(DomainError::Validation(
                "kind must be human or agent".into(),
            ));
        }
        if length <= 1 {
            return Err(DomainError::Validation(
                "length must include @ and a non-empty display name".into(),
            ));
        }
        Ok(Self {
            principal_id,
            kind,
            start,
            length,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MessageReactionSummary {
    pub reaction: String,
    pub count: u64,
    pub reacted_by_viewer: bool,
}

impl MessageReactionSummary {
    pub fn new(
        reaction: impl Into<String>,
        count: u64,
        reacted_by_viewer: bool,
    ) -> Result<Self, DomainError> {
        let reaction = reaction.into();
        if reaction.is_empty() {
            return Err(DomainError::Validation("reaction must be non-empty".into()));
        }
        if count < 1 {
            return Err(DomainError::Validation(
                "count must be a positive integer".into(),
            ));
        }
        Ok(Self {
            reaction,
            count,
            reacted_by_viewer,
        })
    }
}

/// Recursively sort JSON object keys so serialization matches canonical Python `sort_keys=True`.
pub fn canonicalize_json_value(val: &serde_json::Value) -> Result<serde_json::Value, DomainError> {
    match val {
        serde_json::Value::Null | serde_json::Value::Bool(_) | serde_json::Value::String(_) => {
            Ok(val.clone())
        }
        serde_json::Value::Number(n) => {
            if let Some(f) = n.as_f64()
                && !f.is_finite()
            {
                return Err(DomainError::Validation("non-finite JSON number".into()));
            }
            Ok(val.clone())
        }
        serde_json::Value::Array(items) => {
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                out.push(canonicalize_json_value(item)?);
            }
            Ok(serde_json::Value::Array(out))
        }
        serde_json::Value::Object(map) => {
            let mut sorted = BTreeMap::new();
            for (k, v) in map {
                sorted.insert(k.clone(), canonicalize_json_value(v)?);
            }
            let mut out = serde_json::Map::new();
            for (k, v) in sorted {
                out.insert(k, v);
            }
            Ok(serde_json::Value::Object(out))
        }
    }
}

pub fn encode_canonical_json_object(
    value: &serde_json::Value,
    field_name: &str,
) -> Result<(serde_json::Value, String), DomainError> {
    if !value.is_object() {
        return Err(DomainError::Validation(format!(
            "{field_name} must be a JSON object"
        )));
    }
    let normalized = canonicalize_json_value(value)?;
    let encoded = serde_json::to_string(&normalized)
        .map_err(|e| DomainError::Validation(format!("{field_name}: {e}")))?;
    Ok((normalized, encoded))
}

fn is_valid_event_type(s: &str) -> bool {
    let mut segments = s.split('.');
    let Some(first) = segments.next() else {
        return false;
    };
    let mut count = 1usize;
    if !is_lowercase_ident(first) {
        return false;
    }
    for seg in segments {
        count += 1;
        if !is_lowercase_ident(seg) {
            return false;
        }
    }
    count >= 2
}

fn is_lowercase_ident(s: &str) -> bool {
    let mut bytes = s.bytes();
    let Some(first) = bytes.next() else {
        return false;
    };
    if !first.is_ascii_lowercase() {
        return false;
    }
    bytes.all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
}

/// A versioned authoritative-fact envelope independent of any transport.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EventEnvelope {
    pub event_id: EventId,
    pub event_type: String,
    pub event_version: i64,
    pub workshop_id: WorkshopId,
    pub aggregate_type: String,
    pub aggregate_id: AnyOpaqueId,
    pub occurred_at: DateTime<Utc>,
    pub payload: serde_json::Value,
    pub actor_principal_id: Option<PrincipalId>,
    pub idempotency_key: Option<String>,
    pub metadata: serde_json::Value,
    pub envelope_version: i64,
    payload_json: String,
    metadata_json: String,
    content_hash: String,
}

impl EventEnvelope {
    #[allow(clippy::too_many_arguments)]
    pub fn create(
        event_type: impl Into<String>,
        event_version: i64,
        workshop_id: WorkshopId,
        aggregate_type: impl Into<String>,
        aggregate_id: AnyOpaqueId,
        occurred_at: DateTime<Utc>,
        payload: serde_json::Value,
        event_id: Option<EventId>,
        actor_principal_id: Option<PrincipalId>,
        idempotency_key: Option<String>,
        metadata: Option<serde_json::Value>,
    ) -> Result<Self, DomainError> {
        let event_type = event_type.into();
        let aggregate_type = aggregate_type.into();
        if !is_valid_event_type(&event_type) {
            return Err(DomainError::Validation(
                "event_type must be a lowercase dotted identifier".into(),
            ));
        }
        if event_version < 1 {
            return Err(DomainError::Validation(
                "event_version must be a positive integer".into(),
            ));
        }
        if !is_lowercase_ident(&aggregate_type) {
            return Err(DomainError::Validation(
                "aggregate_type must be a lowercase identifier".into(),
            ));
        }
        if let Some(ref key) = idempotency_key {
            if key.trim().is_empty() {
                return Err(DomainError::Validation(
                    "idempotency_key must be non-empty when supplied".into(),
                ));
            }
            if key.len() > 512 {
                return Err(DomainError::Validation(
                    "idempotency_key must be at most 512 characters".into(),
                ));
            }
        }
        let (norm_payload, payload_json) = encode_canonical_json_object(&payload, "payload")?;
        let meta_val = metadata.unwrap_or_else(|| serde_json::json!({}));
        let (norm_metadata, metadata_json) = encode_canonical_json_object(&meta_val, "metadata")?;

        let content_obj = serde_json::json!({
            "actor_principal_id": actor_principal_id.as_ref().map(|p| p.as_str()),
            "aggregate_id": aggregate_id.as_str(),
            "aggregate_type": aggregate_type,
            "envelope_version": ENVELOPE_VERSION,
            "event_type": event_type,
            "event_version": event_version,
            "metadata": norm_metadata,
            "occurred_at": occurred_at.to_rfc3339_opts(chrono::SecondsFormat::Micros, true),
            "payload": norm_payload,
            "workshop_id": workshop_id.as_str(),
        });
        let canonical_content = canonicalize_json_value(&content_obj)?;
        let encoded_content = serde_json::to_string(&canonical_content)
            .map_err(|e| DomainError::Validation(e.to_string()))?;
        let mut hasher = Sha256::new();
        hasher.update(encoded_content.as_bytes());
        let content_hash = hex::encode(hasher.finalize());

        Ok(Self {
            event_id: event_id.unwrap_or_default(),
            event_type,
            event_version,
            workshop_id,
            aggregate_type,
            aggregate_id,
            occurred_at,
            payload: norm_payload,
            actor_principal_id,
            idempotency_key,
            metadata: norm_metadata,
            envelope_version: ENVELOPE_VERSION,
            payload_json,
            metadata_json,
            content_hash,
        })
    }

    pub fn payload_json(&self) -> &str {
        &self.payload_json
    }

    pub fn metadata_json(&self) -> &str {
        &self.metadata_json
    }

    pub fn content_hash(&self) -> &str {
        &self.content_hash
    }
}

pub const WORKSHOP_RUN_ID_KEY: &str = "workshop_run_id";
pub const WORKSHOP_SOURCE_MESSAGE_ID_KEY: &str = "workshop_source_message_id";
pub const WORKSHOP_RESULT_MESSAGE_ID_KEY: &str = "workshop_result_message_id";

/// Canonical messages and run consumed by one memory extraction.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CanonicalMemoryProvenance {
    pub run_id: RunId,
    pub source_message_id: MessageId,
    pub result_message_id: MessageId,
}

impl CanonicalMemoryProvenance {
    pub fn metadata(&self) -> BTreeMap<String, String> {
        let mut map = BTreeMap::new();
        map.insert(WORKSHOP_RUN_ID_KEY.to_string(), self.run_id.to_string());
        map.insert(
            WORKSHOP_SOURCE_MESSAGE_ID_KEY.to_string(),
            self.source_message_id.to_string(),
        );
        map.insert(
            WORKSHOP_RESULT_MESSAGE_ID_KEY.to_string(),
            self.result_message_id.to_string(),
        );
        map
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn opaque_id_roundtrip_and_derived() {
        let wsp = WorkshopId::new();
        assert!(wsp.as_str().starts_with("wsp_"));
        assert_eq!(wsp.as_str().len(), 36);
        let parsed = AnyOpaqueId::parse(wsp.as_str()).unwrap();
        assert_eq!(parsed.as_str(), wsp.as_str());

        let ch1 = ChannelId::from_derived(&wsp, "main").unwrap();
        let ch2 = ChannelId::from_derived(&wsp, "main").unwrap();
        assert_eq!(ch1, ch2);
        assert!(ChannelId::parse("bad_id").is_err());
    }

    #[test]
    fn event_envelope_hashes_deterministically() {
        let wsp = WorkshopId::new();
        let chn = ChannelId::new();
        let now = Utc::now();
        let env1 = EventEnvelope::create(
            WorkshopEventType::ChannelCreated.as_str(),
            1,
            wsp.clone(),
            "channel",
            AnyOpaqueId::from(&chn),
            now,
            serde_json::json!({"b": 2, "a": 1}),
            None,
            None,
            Some("idem-1".into()),
            None,
        )
        .unwrap();
        let env2 = EventEnvelope::create(
            WorkshopEventType::ChannelCreated.as_str(),
            1,
            wsp,
            "channel",
            AnyOpaqueId::from(&chn),
            now,
            serde_json::json!({"a": 1, "b": 2}),
            None,
            None,
            Some("idem-1".into()),
            None,
        )
        .unwrap();
        assert_eq!(env1.payload_json(), r#"{"a":1,"b":2}"#);
        assert_eq!(env1.content_hash(), env2.content_hash());
        assert_ne!(env1.event_id, env2.event_id);
    }
}
