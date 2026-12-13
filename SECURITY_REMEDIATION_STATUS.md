# Security Model & Remediation Status (Spear)

Spear carries forward and implements in Rust the hardened security controls inherited from `dcellison/kai`:

- **Protected Installation Validation (`spear-core::protected_config`)**: Verifies root ownership, non-world/group permissions (`0600` / `0700`), and rejects symlinks when running under `SPEAR_DEPLOYMENT_MODE=protected` (`/etc/spear/`).
- **Per-User OS Isolation (`spear-core::user_isolation`, `subprocess_identity`)**: Maps principals to dedicated OS accounts via `sudo -u`, sanitizes subprocess environments (stripping bot secrets, internal keys, and proxy credentials), and confines workspace/upload file operations.
- **Internal API Scopes (`spear-core::internal_api`, `spear-integrations::webhook`)**: Binds per-attempt credentials via constant-time verification (`subtle::ConstantTimeEq`) to specific principals/channels/profiles, enforces least-privilege scopes per endpoint, and rejects caller-supplied identity selector fields (`user_id`, `chat_id`, `principal_id`, `channel_id`, `agent_id`, `runtime_profile_id`, `os_user`, etc.).
- **SSRF Origin Pinning (`spear-integrations::services`)**: Validates `path_suffix` against percent-encoded `?`, `#`, `\`, `//`, `@`, and `..` traversal while pinning final URL origin to configured service hosts and capping responses at 10 MiB.
- **Transport Separation (`spear-integrations::webhook`)**: Hosts `/webhook*` and `/api/*` exclusively on `127.0.0.1`; optional `WORKSHOP_LAN_HOST` exposes only `/workshop/` and `/v1/*` authenticated bearer endpoints.
- **TOTP Two-Factor Authentication (`spear-core::totp`)**: RFC 6238 SHA-1 codes with persistent per-principal failure lockout in `/etc/spear/totp.attempts`.
- **Prompt Injection Boundaries (`spear-core::prompt_utils`)**: Random per-invocation boundaries wrapping untrusted PR diffs, issue bodies, and recalled memory JSON lines.
