//! Core domain types, configuration, security isolation, and contracts for Spear.

pub mod agent_failure;
pub mod backend_registry;
pub mod capability_registry;
pub mod config;
pub mod context_authority;
pub mod domain;
pub mod internal_api;
pub mod locks;
pub mod named_access;
pub mod prompt_utils;
pub mod protected_config;
pub mod streaming_text;
pub mod subprocess_identity;
pub mod totp;
pub mod user_isolation;
