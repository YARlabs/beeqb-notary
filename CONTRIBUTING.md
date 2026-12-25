# Contributing to Notary

Thank you for your interest in contributing to **Notary**!

## Development Setup

1. Install **Rust nightly** (pinned by `rust-toolchain.toml`, Edition 2024):
   ```bash
   rustup toolchain install nightly --component clippy --component rustfmt
   ```
2. Start PostgreSQL 18 via Docker Compose:
   ```bash
   docker compose up -d --wait
   ```
3. Run the full test suite and linter before opening a pull request:
   ```bash
   cargo clippy --workspace --all-targets -- -D warnings
   cargo test --workspace
   npm --prefix mcp/notary-mcp test
   node --test sdk/typescript/test/sdk.test.mjs
   PYTHONPATH=sdk/python python3 -m unittest discover -s sdk/python/tests
   ```

## Guidelines

- Keep `notary-core` deterministic and dependency-light.
- Maintain forward/backward compatibility on all versioned protocol structs (`version`, `notary_id`, `notary_key_id`, `witness_cosignatures`, `timestamp_anchors`); never add `#[serde(deny_unknown_fields)]` to protocol types.
- Add unit or integration tests for every new cryptographic primitive, policy rule, or API endpoint.
- Format code with `cargo fmt --all`.
- Whatever is hashed, signed or verified has vectors in `testdata/`, and every language tests against them. Change `testdata/receipts.mjs` and run `node testdata/receipts.mjs`, never a single implementation.
- `crates/notary-server/ui/verify.mjs` is the original of the JavaScript verifier; copy it to `mcp/notary-mcp/src/` and `sdk/typescript/src/` after a change (a test compares them).
- A new route goes into `crates/notary-server/ui/openapi.json`, and a new metric used in `monitoring/alerts.yml` must exist: tests check both.
