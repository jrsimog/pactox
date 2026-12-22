## Summary

Describe what this change does and why.

## Pactox Invariants Checklist

- [ ] Respects `unsafe_code = "forbid"`, `unwrap_used = "deny"`, `expect_used = "deny"`, and `dbg_macro = "deny"`
- [ ] Zero narrative inline `//` or `/* */` comments in `crates/`
- [ ] Keeps `pactox-core` pure (zero I/O, zero `tokio`, zero `clap`) and public enums `#[non_exhaustive]`
- [ ] Keeps bounded `stdio` framing, `stderr` drain, `kill_on_drop(true)`, and URL/header credential redaction intact
- [ ] Keeps `RULE_CATALOG`, CLI flags, `.pactox.example.toml`, and `README.md` in parity
- [ ] Keeps `action.yml` inputs env-bound and cross-OS compatible (Linux, macOS, Windows)

## Verification Executed

- [ ] `cargo fmt --all -- --check`
- [ ] `cargo clippy --workspace --all-targets -- -D warnings`
- [ ] `cargo test --workspace`
- [ ] `RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps`
- [ ] Live MCP / CLI checks when transport or CLI behavior changed

## Docs Parity

- [ ] `README.md`, `docs/index.html`, `server.json`, `packaging/npm`, and `packaging/pypi` updated if public rules, flags, versions, or Action inputs changed
