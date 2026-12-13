# Continuous integration validation

Spear runs two parallel CI lanes on pushes and pull requests to `main`:

- `rust`: checks formatting (`cargo fmt --all -- --check`), lints (`cargo clippy --workspace --all-targets`), runs the full Rust test suite (`cargo test --workspace`), and proves transport isolation (`cargo test -p spear-cli --no-default-features` without Telegram).
- `workshop-client`: runs `npm ci && npm run check` inside `workshop-client/` (typecheck, Vitest suite, Vite production build, and verification that `crates/spear-workshop/static/` matches the built output).
