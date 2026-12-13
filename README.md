# Spear

**Spear** is a pure Rust multi-backend coding agent runtime and collaborative Workshop platform (forked and rewritten from [`dcellison/kai`](https://github.com/dcellison/kai)), pairing multi-user / multi-agent browser workspaces with optional Telegram chat control, GitHub PR review & issue triage, scheduled tasks, and persistent semantic memory.

> Fork attribution: Spear was forked from [`dcellison/kai`](https://github.com/dcellison/kai) (Apache License 2.0) and converted cleanly from Python to a pure Rust workspace (`spear-*` crates + `spear` binary) with the rebranded React/TypeScript `workshop-client` embedded directly via `rust-embed`.

## Architecture

| Crate | Responsibility |
|-------|----------------|
| `spear-core` | Typed `OpaqueId` domain IDs, canonical `EventEnvelope` SHA-256 hashing, config & model registry, protected config validation, internal API HMAC/token auth, TOTP 2FA |
| `spear-store` | SQLite event store (96 Workshop schema migrations), `CanonicalConversationProjection`, sessions, scheduled jobs, JSONL history logs |
| `spear-backends` | Persistent & one-shot drivers for **Claude Code**, **OpenAI Codex**, **Goose (ACP)**, **OpenCode (ACP)**, and **Pi**, live model discovery, subprocess pooling |
| `spear-memory` | Pure-Rust SQLite vector memory store (`spear_vectors.db`), local / HTTP embedders, fact extraction, consolidation, reconciliation, backup & smoke CLI |
| `spear-workshop` | Authenticated browser API (`/v1/*`), SSE streams, enrollment grants & bearer sessions, delivery outbox, scheduler, execution coordinator, embedded Workshop SPA |
| `spear-integrations` | Loopback + optional LAN HTTP listeners, SSRF-pinned external HTTP services proxy (`services.yaml`), GitHub webhook automation (PR review & issue triage), `whisper-cli` + `piper` voice/TTS |
| `spear-telegram` | Optional Telegram Bot API adapter (`telegram` Cargo feature), webhook/polling ingress, 24 slash commands, inline keyboards, outbox worker |
| `spear-cli` | `spear` daemon, `install`, `totp`, `memory`, `workshop`, `smoke`, and `refresh-models` CLI |
| `workshop-client` | React + TypeScript Workshop frontend compiled directly into `crates/spear-workshop/static/` |

## Prerequisites

- **Rust toolchain** (edition 2024, Rust 1.85+)
- **Node.js 22+** (only needed when rebuilding `workshop-client/`; prebuilt assets are committed inside `crates/spear-workshop/static/`)
- At least one supported CLI agent backend installed locally (`claude`, `codex`, `goose`, `opencode`, or `pi`)
- Optional media CLIs: `ffmpeg` + `whisper-cli` (voice input) and `piper` binary (voice output)
- Optional `gh` CLI (GitHub PR review & issue triage automation)

## Quick Start

```bash
git clone https://github.com/oiupoyt/spear.git
cd spear

# Copy starter configuration templates
cp templates/.env .env
cp templates/users.yaml users.yaml
cp templates/services.yaml services.yaml
cp templates/workspaces.yaml workspaces.yaml

# Edit .env with your runtime/token choices, then run:
cargo run --bin spear
```

### Build & Install

```bash
cargo build --release --bin spear
./target/release/spear --help
```

Build without Telegram support:

```bash
cargo build --release --bin spear --no-default-features
```

### Operator CLI Subcommands

```bash
spear run                                  # Start daemon (default)
spear install {config|apply|status|runtime-access}
spear totp {setup|status|reset}
spear memory {stats|purge|smoke|backup}
spear workshop client-access {list-humans|provision-human|issue-enrollment|revoke-device|revoke-enrollment}
spear workshop transcript export --channel-id <chn_...>
spear workshop integration-route {status|set --channel-id <chn_...>}
spear workshop model-catalogue {refresh-all|list}
spear refresh-models
```

## Verification

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets
cargo test --workspace
cargo test -p spear-cli --no-default-features
cd workshop-client && npm ci && npm run check
```

## License

Licensed under the [Apache License 2.0](LICENSE).
