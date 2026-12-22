# Pactox Project Instructions

Pactox is a modular Rust 2024 workspace (MSRV 1.95) implementing an offline-first contract auditor, multi-LLM schema compatibility checker, token budget tracker, and surface security scanner for Model Context Protocol (MCP) servers.

## Architecture Boundaries

- `crates/pactox-core`: pure domain logic only. No `tokio`, no filesystem I/O, no network, no `clap`. Includes custom declarative rules (`PX-CUST-*`), deterministic autofix, XSS-safe HTML dashboards, multi-server shadowing (`PX-SEC-005`), textual tool-poisoning (`PX-SEC-004`), and conformance evaluation (`PX-CONF-001..006`).
- `crates/pactox-transport`: async edge boundary for `stdio`, Streamable HTTP/SSE, credential redaction, safe read-only smoke selection, runtime conformance probes, and opt-in BYOK semantic AI auditing (`PX-AI-001..002`).
- `crates/pactox-cli`: thin `clap` binary (`pactox`) with 12 subcommands (`init`, `snapshot`, `diff`, `compat`, `check`, `scan`, `smoke`, `fix`, `mcp`, `lsp`, `demo`, `explain`) and granular CI exit codes (`0`, `2`, `10`, `11`, `12`, `13`, `14`).

## Engineering Standards

- Follow Rust 2024 and MSRV `1.95`. Keep `rust 1.96.0` pinned in `.tool-versions`.
- Workspace lints enforce `unsafe_code = "forbid"`, `missing_docs = "warn"`, `unwrap_used = "deny"`, `expect_used = "deny"`, `dbg_macro = "deny"`, `todo = "deny"`, and `unimplemented = "deny"`.
- Zero narrative inline comments (`//` or `/* */`) in `.rs` files. Use `//!` for crate/module docs and `///` for public items (only `// FIXME:` and `// SAFETY:` are permitted exceptions).
- Follow `desarrollo-rust`: 1 issue = 1 branch = 1 commit, and full local verification (`check`, `clippy -D warnings`, `fmt --check`, `test`, `doc`) in green before push.
