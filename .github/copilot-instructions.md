# Repository Instructions for Copilot (`pactox`)

- Respect workspace lints in `Cargo.toml`: `unsafe_code = "forbid"`, `missing_docs = "warn"`, `unwrap_used = "deny"`, `expect_used = "deny"`, `dbg_macro = "deny"`, `todo = "deny"`, and `unimplemented = "deny"`.
- Zero narrative inline comments (`//` or `/* */`) in `crates/`; use `//!` for module docs and `///` for public items (only `// FIXME:` and `// SAFETY:` are permitted exceptions).
- Architecture boundaries:
  - `crates/pactox-core`: pure domain logic only (zero I/O, zero `tokio`, zero `clap`). Keep `#[non_exhaustive]` on public enums.
  - `crates/pactox-transport`: live `stdio` and Streamable HTTP/SSE MCP capture with bounded lines (16 MiB), redirect blocking, same-origin SSE validation, concurrent `stderr` drain, `kill_on_drop(true)`, URL/header redaction, `readOnlyHint: true` smoke filtering, 6 safe conformance probes (`PX-CONF-001..006`), and opt-in BYOK `--ai-audit` (`PX-AI-001..002`).
  - `crates/pactox-cli`: thin `clap` binary with strict `.pactox.toml` loading (`deny_unknown_fields`), 12 subcommands (`scan`, `fix`, `mcp`, `lsp`, `demo`), custom `--rules`, HTML dashboards (`--html-out`), granular exit codes (`0`, `2`, `10`, `11`, `12`, `13`, `14`), and single-pass `--sarif-out`/`--markdown-out`.
- Keep `RULE_CATALOG` in `crates/pactox-core/src/rules.rs` aligned with `README.md`, `docs/index.html`, `server.json`, `packaging/npm`, and `packaging/pypi`.
- Keep `action.yml` inputs passed through `env:`, ref-pinned via `GITHUB_ACTION_REF` when `version: auto`, and compatible with Linux, macOS, and Windows runners.
- Before finishing any change, verify locally:
  - `cargo fmt --all -- --check`
  - `cargo clippy --workspace --all-targets -- -D warnings`
  - `cargo test --workspace`
  - `RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps`
