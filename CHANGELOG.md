# Changelog

## 2.1.0 (Spear Rust Conversion & Rebrand)

- Forked from `dcellison/kai` (Apache License 2.0) and rewritten from Python to a pure Rust Cargo workspace (`spear-core`, `spear-store`, `spear-backends`, `spear-memory`, `spear-workshop`, `spear-integrations`, `spear-telegram`, `spear-cli` binary `spear`).
- Rebranded identifiers, environment variables (`SPEAR_*`), system paths (`/etc/spear/`, `/opt/spear/`, `/var/lib/spear/`), systemd/launchd service units (`spear.service`, `com.syrinx.spear.plist`), HTTP delivery header (`X-Spear-Delivery`), and Workshop client enrollment/session tokens (`spear_ws_enroll_v1`, `spear_ws_v1`).
- Replaced Python optional runtimes (`mem0ai`, `sentence-transformers`, `piper-tts`) with pure Rust SQLite vector storage + local/HTTP embeddings (`spear-memory`) and direct `whisper-cli` / `piper` + `ffmpeg` subprocess wrappers (`spear-integrations`).
- Preserved all 96 Workshop SQLite schema migrations, 87 canonical event types, 5 agent backends (`claude`, `codex`, `goose`, `opencode`, `pi`), 17 `/api/*` internal endpoints, `/v1/*` Workshop endpoints + SSE streams, and 24 Telegram slash commands (gated behind the optional `telegram` Cargo feature).
- Rebranded `workshop-client/` to Spear and rebuilt embedded static assets into `crates/spear-workshop/static/`.
