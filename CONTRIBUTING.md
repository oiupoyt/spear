# Contributing to Spear

Thanks for your interest in contributing to Spear.

## Development Setup

```bash
git clone https://github.com/oiupoyt/spear.git
cd spear

# Build and run Rust tests
cargo fmt --all -- --check
cargo clippy --workspace --all-targets
cargo test --workspace
cargo test -p spear-cli --no-default-features

# Build and verify Workshop React client (outputs into crates/spear-workshop/static/)
cd workshop-client
npm ci
npm run check
```

Requires **Rust 1.85+** (edition 2024 toolchain) and **Node.js 22+** when modifying `workshop-client/`.

## Project Standards

- Keep pure Rust crates warning-free under `cargo clippy --workspace --all-targets`.
- Maintain strict adapter isolation so `cargo test -p spear-cli --no-default-features` (core + Workshop without Telegram) always builds and passes.
- When changing anything under `workshop-client/`, run `npm run check` so `crates/spear-workshop/static/` matches the built bundle.
- Use `spear-core::domain::OpaqueId` typed IDs for canonical Workshop entities and record state transitions in the SQLite event store before updating projections or outbound adapters.
