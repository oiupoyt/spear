# Spear — Coding Agent Guidelines

Spear is a pure Rust multi-backend agent bridge & Workshop collaboration platform (forked and rewritten from `dcellison/kai`), with an embedded React/TypeScript SPA in `workshop-client/`.

## Workspace Structure

- `crates/spear-core`: Domain opaque IDs, event envelope & canonical hashing, config, protected config/isolation, internal API auth, TOTP, model registry, capability registry.
- `crates/spear-store`: SQLite schema (96 Workshop migrations), append-only event store, projection builder, session & JSONL history stores.
- `crates/spear-backends`: Persistent & one-shot drivers for Claude, Codex, Goose, OpenCode, and Pi, plus live model discovery and subprocess pooling.
- `crates/spear-memory`: Pure-Rust SQLite vector memory store, local deterministic / HTTP embedders, extraction, consolidation, reconciliation, backup, and smoke CLI.
- `crates/spear-workshop`: Workshop browser API (`/v1/*`), SSE event streams, enrollment grants & bearer sessions, delivery outbox, scheduler, coordinator, embedded static shell.
- `crates/spear-integrations`: Loopback + LAN HTTP servers, SSRF-pinned external services proxy, GitHub webhooks/automation/PR review/issue triage, local `whisper-cli` transcription & `piper` TTS.
- `crates/spear-telegram`: Optional Telegram Bot API client, webhook ingress (`/webhook/telegram`), polling loop, 24 slash commands, outbox worker (`telegram` feature on `spear-cli`).
- `crates/spear-cli`: `spear` binary daemon, install CLI, TOTP CLI, memory admin CLI, Workshop operator CLI.
- `workshop-client/`: React + TypeScript Workshop frontend compiled directly into `crates/spear-workshop/static/`.

## Verification

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets
cargo test --workspace
cargo test -p spear-cli --no-default-features
cd workshop-client && npm run check
```
