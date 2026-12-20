# Repository Instructions for Copilot (`pactox`)

- Respect workspace lints in `Cargo.toml`: `unsafe_code = "forbid"`, `missing_docs = "warn"`, `unwrap_used = "deny"`, `expect_used = "deny"`, `dbg_macro = "deny"`, `todo = "deny"`, and `unimplemented = "deny"`.
- Zero narrative inline comments (`//` or `/* */`) in `crates/`; use `//!` for module docs and `///` for public items (only `// FIXME:` and `// SAFETY:` are permitted exceptions).
- Architecture boundaries:
  - `crates/pactox-core`: pure domain logic only (zero I/O, zero `tokio`, zero `clap`). Keep `#[non_exhaustive]` on public enums.
  - `crates/pactox-transport`: live `stdio` MCP capture with bounded lines (16 MiB), concurrent `stderr` drain, `kill_on_drop(true)`, URL/header redaction, and `readOnlyHint: true` smoke filtering.
  - `crates/pactox-cli`: thin `clap` binary with strict `.pactox.toml` loading (`deny_unknown_fields`), granular exit codes (`0`, `2`, `10`, `11`, `12`, `13`), and single-pass `--sarif-out`/`--markdown-out`.
- Keep `RULE_CATALOG` in `crates/pactox-core/src/rules.rs` aligned with `README.md`.
- Keep `action.yml` inputs passed through `env:`, ref-pinned via `GITHUB_ACTION_REF` when `version: auto`, and compatible with Linux, macOS, and Windows runners.
- Before finishing any change, verify locally:
  - `cargo fmt --all -- --check`
  - `cargo clippy --workspace --all-targets -- -D warnings`
  - `cargo test --workspace`
  - `RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps`
