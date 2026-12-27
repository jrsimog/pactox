# Contributing to `pactox`

Thank you for your interest in contributing to `pactox`. We welcome bug fixes, new audit rules, transport improvements, documentation updates, and test cases.

## Before You Start

- **Questions, custom rules, or CI recipes:** use [GitHub Discussions](https://github.com/jrsimog/pactox/discussions) instead of opening an issue.
- **Security vulnerabilities:** do **not** open a public issue. Follow [`SECURITY.md`](SECURITY.md) and report privately through [GitHub Security Advisories](https://github.com/jrsimog/pactox/security/advisories/new).
- **New built-in rules (`PX-*`) or breaking CLI/Action changes:** open an issue or discussion first so we can agree on rule IDs, severity defaults, and SARIF output.

## Development Environment

- Rust `1.95+` (Edition 2024)

Clone and run the workspace test suite:

```bash
git clone https://github.com/jrsimog/pactox.git
cd pactox
cargo test --workspace
```

## Workspace Architecture & Invariants

Every pull request must uphold the following invariants:

1. **Zero unsafe & panic-free workspace:** respect `unsafe_code = "forbid"`, `unwrap_used = "deny"`, `expect_used = "deny"`, and `dbg_macro = "deny"`.
2. **Pure `pactox-core`:** keep `pactox-core` 100% pure with zero I/O, zero `tokio`, and zero `clap`; keep public enums `#[non_exhaustive]`.
3. **Clean code style:** zero narrative inline `//` or `/* */` comments in `crates/`.
4. **Safe transport bounds:** preserve bounded `stdio` framing, `stderr` drain, `kill_on_drop(true)`, HTTP redirect blocking, and URL/header credential redaction in `pactox-transport`.
5. **Cross-OS Action safety:** keep `action.yml` inputs env-bound and compatible with Linux, macOS, and Windows runners.
6. **Rule & docs parity:** keep `RULE_CATALOG`, CLI flags, `.pactox.example.toml`, `README.md`, and `docs/index.html` in sync.

## Verification Checklist

Run these checks before opening a pull request:

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps
```

## Pull Request Process

1. Fork the repository and create a focused branch from `main`.
2. Keep commits scoped (Conventional Commits such as `fix:`, `feat:`, `perf:`, `docs:`, `chore:` are preferred).
3. Add unit or integration tests covering every new rule, fix, or transport edge case.
4. Fill out the pull request template checklist and ensure all CI workflows pass.

## Code of Conduct

Participation in this repository is governed by the [Code of Conduct](CODE_OF_CONDUCT.md).
